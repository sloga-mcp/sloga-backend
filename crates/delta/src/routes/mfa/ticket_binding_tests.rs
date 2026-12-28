//! SEC-001: an MFA ticket authorizes a request only together with a session
//! of the account that passed MFA.
//!
//! A. One test per ticket route. The attacker holds the victim's session
//!    token and a validated ticket minted on the attacker's own account. The
//!    route must refuse, the victim's state must not move, and the attacker's
//!    ticket must survive: a mismatch does not burn it. The victim has TOTP
//!    and recovery codes, and every body carries the victim's correct
//!    password, so each refusal can only come from the binding. Two positive
//!    controls send the victim's own ticket and succeed.
//! B. The guards on a bare Rocket, with no route logic behind them.
//! C. Every route file that takes a ticket guard is listed in
//!    `TICKET_ROUTES`, and each listed route has its test here.
//!
//! D. A passkey as the ticket factor (`PUT /auth/mfa/ticket`): the same
//!    attacker cannot mint a ticket for the victim with a passkey of their
//!    own, a challenge stays with the session that started it, and a ticket
//!    minted with a passkey is bound like any other.
//!
//! Up to the passkey routes, only APIs that exist at 05b50d57 are used: with
//! the passkey rows, their tests and section D taken out, this file also
//! compiles on the unfixed tree, where every A and B test fails.

use std::collections::BTreeSet;
use std::path::Path;

use revolt_database::{prot_key_admin, prot_user_account};
use revolt_database::{
    Account, MFATicket, Member, PartialUser, Passkey, Session, Totp, UnvalidatedTicket, User,
    ValidatedTicket,
};
use revolt_models::v0;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::{Client, LocalRequest};

use crate::routes::e2ee::tests::{publish_device, TestDevice};
use crate::util::passkey;
use crate::util::passkey_soft::SoftPasskey;
use crate::util::test::{rt, without_comments, without_whitespace, TestHarness};

/// Every route file under `src/routes` that takes a ticket guard, with the
/// test below that sends it a foreign ticket. `mfa/create_ticket.rs` is not
/// here: it no longer takes a ticket (D3).
const TICKET_ROUTES: &[(&str, &str)] = &[
    ("account/change_email.rs", "foreign_ticket_change_email"),
    (
        "account/change_password.rs",
        "foreign_ticket_change_password",
    ),
    ("account/delete_account.rs", "foreign_ticket_delete_account"),
    (
        "account/disable_account.rs",
        "foreign_ticket_disable_account",
    ),
    ("account/email_add.rs", "foreign_ticket_email_add_start"),
    ("admin/prot_adjust.rs", "foreign_ticket_admin_prot_adjust"),
    ("admin/prot_orders.rs", "foreign_ticket_admin_prot_orders"),
    (
        "admin/prot_terminate.rs",
        "foreign_ticket_admin_prot_terminate",
    ),
    ("admin/prot_store.rs", "foreign_ticket_admin_prot_store"),
    (
        "admin/server_terminate.rs",
        "foreign_ticket_admin_server_terminate",
    ),
    (
        "admin/takedown_common.rs",
        "takedown_ticket_is_spent_by_one_action",
    ),
    ("admin/takedown_holds.rs", "foreign_ticket_takedown_holds"),
    ("admin/takedown_remove.rs", "foreign_ticket_takedown_remove"),
    ("admin/takedown_review.rs", "foreign_ticket_takedown_review"),
    (
        "channels/protected_entitlement_grant.rs",
        "foreign_ticket_protected_entitlement_grant",
    ),
    ("e2ee/delete_backup.rs", "foreign_ticket_delete_backup"),
    ("e2ee/device_ledger_put.rs", "foreign_ticket_device_ledger"),
    ("e2ee/dm_marks.rs", "foreign_ticket_clear_dm_mark"),
    ("e2ee/get_backup.rs", "foreign_ticket_get_backup"),
    ("e2ee/publish_keys.rs", "foreign_ticket_publish_keys"),
    ("e2ee/revoke_device.rs", "foreign_ticket_revoke_device"),
    ("e2ee/set_only.rs", "foreign_ticket_set_e2ee_only"),
    ("mfa/fetch_recovery.rs", "foreign_ticket_fetch_recovery"),
    (
        "mfa/generate_recovery.rs",
        "foreign_ticket_generate_recovery",
    ),
    ("mfa/totp_disable.rs", "foreign_ticket_totp_disable"),
    (
        "mfa/totp_generate_secret.rs",
        "foreign_ticket_totp_generate_secret",
    ),
    ("passkey/manage.rs", "foreign_ticket_passkey_remove"),
    (
        "passkey/register.rs",
        "foreign_ticket_passkey_register_finish",
    ),
    ("servers/server_edit.rs", "foreign_ticket_server_edit"),
    ("session/revoke.rs", "foreign_ticket_session_revoke"),
    ("session/revoke_all.rs", "foreign_ticket_session_revoke_all"),
    ("users/change_username.rs", "foreign_ticket_change_username"),
];

/// The victim's correct current password (`TestHarness::account_from_user`).
const VICTIM_PASSWORD: &str = "password_insecure";

/// Victim V, with TOTP enabled, recovery codes and two sessions, and
/// attacker A, who holds V's session token and a validated ticket for A's
/// own account.
struct Pair {
    harness: TestHarness,
    victim: Account,
    victim_user: User,
    victim_session: Session,
    victim_other_session: Session,
    attacker_user: User,
    attacker_ticket: MFATicket,
}

/// What a refused request must leave alone.
///
/// `lockout` is not compared: whether a refused request counts an attempt is
/// the business of `session/mfa_limit_tests.rs`, not of the binding.
struct VictimState {
    account: serde_json::Value,
    sessions: Vec<String>,
    devices: Vec<String>,
}

async fn saved_ticket(harness: &TestHarness, account_id: &str, validated: bool) -> MFATicket {
    let ticket = MFATicket::new(account_id.to_string(), validated);
    ticket.save(&harness.db).await.expect("`MFATicket`");
    ticket
}

async fn ticket_exists(harness: &TestHarness, ticket: &MFATicket) -> bool {
    harness
        .db
        .fetch_ticket_by_token(&ticket.token)
        .await
        .is_ok()
}

/// `request` with a session token and a ticket.
fn with_ticket<'c>(
    request: LocalRequest<'c>,
    session: &Session,
    ticket: &MFATicket,
) -> LocalRequest<'c> {
    request
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("x-mfa-ticket", ticket.token.clone()))
}

async fn pair() -> Pair {
    pair_as(None).await
}

/// `pair()`, with the victim's user id fixed when `victim_id` is set.
async fn pair_as(victim_id: Option<String>) -> Pair {
    let harness = TestHarness::new().await;

    let (mut victim, victim_session, victim_user) = match victim_id {
        None => harness.new_user().await,
        Some(id) => {
            let user = User::create(&harness.db, TestHarness::rand_string(), Some(id), None)
                .await
                .expect("victim `User`");
            let (account, session) = harness.account_from_user(user.id.clone()).await;
            (account, session, user)
        }
    };
    victim.mfa.totp_token = Totp::Enabled {
        secret: "secret".to_string(),
    };
    victim.mfa.generate_recovery_codes();
    victim.save(&harness.db).await.expect("victim MFA");
    let victim_other_session = victim
        .create_session(&harness.db, String::new())
        .await
        .expect("victim's second `Session`");

    let (attacker, _, attacker_user) = harness.new_user().await;
    let attacker_ticket = saved_ticket(&harness, &attacker.id, true).await;

    let pair = Pair {
        harness,
        victim,
        victim_user,
        victim_session,
        victim_other_session,
        attacker_user,
        attacker_ticket,
    };

    // Every MFA-gated branch is live, so a refusal is the binding's doing
    let account = pair.victim_account().await;
    assert!(account.mfa.is_active(), "setup: the victim's TOTP is on");
    assert!(
        !account.mfa.recovery_codes.is_empty(),
        "setup: the victim has recovery codes"
    );
    assert!(account.verify_password(VICTIM_PASSWORD).is_ok());
    assert_eq!(victim_state(&pair).await.sessions.len(), 2);
    assert!(ticket_exists(&pair.harness, &pair.attacker_ticket).await);

    pair
}

async fn victim_state(pair: &Pair) -> VictimState {
    let db = &pair.harness.db;
    let account = pair.victim_account().await;

    let mut sessions: Vec<String> = db
        .fetch_sessions(&pair.victim.id)
        .await
        .expect("victim's sessions")
        .into_iter()
        .map(|session| session.id)
        .collect();
    sessions.sort();

    let mut devices: Vec<String> = db
        .fetch_e2ee_identities(&pair.victim.id)
        .await
        .expect("victim's E2EE devices")
        .into_iter()
        .map(|identity| identity.device_id)
        .collect();
    devices.sort();

    VictimState {
        account: json!({
            "email": account.email,
            "email_normalised": account.email_normalised,
            "password": account.password,
            "verification": account.verification,
            "password_reset": account.password_reset,
            "mfa": account.mfa,
            "disabled": account.disabled,
            "deletion": account.deletion,
        }),
        sessions,
        devices,
    }
}

impl Pair {
    /// The attacker's request: the victim's session, the attacker's ticket.
    fn forged<'c>(&self, request: LocalRequest<'c>) -> LocalRequest<'c> {
        with_ticket(request, &self.victim_session, &self.attacker_ticket)
    }

    async fn victim_account(&self) -> Account {
        self.harness
            .db
            .fetch_account(&self.victim.id)
            .await
            .expect("victim `Account`")
    }

    async fn assert_unchanged(&self, route: &str, before: &VictimState) {
        let after = victim_state(self).await;
        assert_eq!(
            before.account, after.account,
            "{}: the victim's account changed",
            route
        );
        assert_eq!(
            before.sessions, after.sessions,
            "{}: the victim's sessions changed",
            route
        );
        assert_eq!(
            before.devices, after.devices,
            "{}: the victim's E2EE devices changed",
            route
        );
    }

    async fn assert_ticket_kept(&self, route: &str) {
        assert!(
            ticket_exists(&self.harness, &self.attacker_ticket).await,
            "{}: the attacker's ticket was consumed by a request it could not authorize",
            route
        );
    }
}

/// A backup for `device_id`, uploaded from the session the device is bound
/// to. The header is the one `e2ee::tests::backup_header` builds.
async fn put_backup(harness: &TestHarness, session: &Session, user_id: &str, device_id: &str) {
    let header = format!(
        "{{\"v\":1,\"kdf\":{{\"alg\":\"argon2id\",\"m_kib\":262144,\"t\":3,\"p\":4}},\
         \"salt\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"nonce\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\
         \"user_id\":\"{}\",\"device_id\":\"{}\",\
         \"generation\":1,\"created_at\":0}}",
        user_id, device_id
    );
    let body = v0::DataPutE2EEBackup {
        device_id: device_id.to_string(),
        header,
        ciphertext: "AAAAAAAAAAAAAAAA".to_string(),
        generation: 1,
    };

    let status = harness
        .client
        .put("/e2ee/backup")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", session.token.clone()))
        .body(serde_json::to_string(&body).unwrap())
        .dispatch()
        .await
        .status();
    assert_eq!(status, Status::Ok, "setup: backup upload");
    assert!(harness
        .db
        .fetch_e2ee_backup(user_id, device_id)
        .await
        .expect("backup lookup")
        .is_some());
}

// ========================================================================
// A. Route matrix
// ========================================================================

#[test]
fn foreign_ticket_totp_disable() {
    rt().block_on(foreign_ticket_totp_disable_case())
}

/// DELETE /auth/mfa/totp would strip the victim's TOTP.
async fn foreign_ticket_totp_disable_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.delete("/auth/mfa/totp"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "totp_disable");
    assert!(
        pair.victim_account().await.mfa.is_active(),
        "totp_disable: the victim's TOTP was turned off"
    );
    pair.assert_unchanged("totp_disable", &before).await;
    pair.assert_ticket_kept("totp_disable").await;
}

#[test]
fn foreign_ticket_totp_generate_secret() {
    rt().block_on(foreign_ticket_totp_generate_secret_case())
}

/// POST /auth/mfa/totp would install a TOTP secret the attacker knows. The
/// route refuses to re-secret an enabled TOTP, so the victim's is off here:
/// otherwise the route itself would refuse, and the test would prove nothing.
async fn foreign_ticket_totp_generate_secret_case() {
    let mut pair = pair().await;
    pair.victim.mfa.totp_token = Totp::Disabled;
    pair.victim
        .save(&pair.harness.db)
        .await
        .expect("victim TOTP off");
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.post("/auth/mfa/totp"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "totp_generate_secret");
    assert!(
        matches!(pair.victim_account().await.mfa.totp_token, Totp::Disabled),
        "totp_generate_secret: a pending secret was installed"
    );
    pair.assert_unchanged("totp_generate_secret", &before).await;
    pair.assert_ticket_kept("totp_generate_secret").await;
}

#[test]
fn foreign_ticket_fetch_recovery() {
    rt().block_on(foreign_ticket_fetch_recovery_case())
}

/// POST /auth/mfa/recovery would hand over the victim's recovery codes. It
/// changes nothing, so the status and the kept ticket are what bite.
async fn foreign_ticket_fetch_recovery_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.post("/auth/mfa/recovery"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "fetch_recovery");
    pair.assert_unchanged("fetch_recovery", &before).await;
    pair.assert_ticket_kept("fetch_recovery").await;
}

#[test]
fn foreign_ticket_generate_recovery() {
    rt().block_on(foreign_ticket_generate_recovery_case())
}

/// PATCH /auth/mfa/recovery would rotate the codes to ones the attacker reads.
async fn foreign_ticket_generate_recovery_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.patch("/auth/mfa/recovery"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "generate_recovery");
    assert_eq!(
        pair.victim_account().await.mfa.recovery_codes,
        pair.victim.mfa.recovery_codes,
        "generate_recovery: the victim's recovery codes were rotated"
    );
    pair.assert_unchanged("generate_recovery", &before).await;
    pair.assert_ticket_kept("generate_recovery").await;
}

#[test]
fn foreign_ticket_change_password() {
    rt().block_on(foreign_ticket_change_password_case())
}

/// PATCH /auth/account/change/password takes `Option<ValidatedTicket>`. The
/// guard yields no ticket, and with MFA on the route refuses that with
/// InvalidCredentials (401), before it looks at the password.
async fn foreign_ticket_change_password_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.patch("/auth/account/change/password"))
        .header(ContentType::JSON)
        .body(
            json!({
                "password": format!(
                    "{}-{}",
                    TestHarness::rand_string(),
                    TestHarness::rand_string()
                ),
                "current_password": VICTIM_PASSWORD,
            })
            .to_string(),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Unauthorized, "change_password");
    assert!(
        pair.victim_account()
            .await
            .verify_password(VICTIM_PASSWORD)
            .is_ok(),
        "change_password: the victim's password was changed"
    );
    pair.assert_unchanged("change_password", &before).await;
    pair.assert_ticket_kept("change_password").await;
}

#[test]
fn foreign_ticket_change_email() {
    rt().block_on(foreign_ticket_change_email_case())
}

/// PATCH /auth/account/change/email takes `Option<ValidatedTicket>`, as
/// change_password does: InvalidCredentials (401) with MFA on. The address is
/// on a domain `validate_email` accepts (`example.com` is blocked).
async fn foreign_ticket_change_email_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.patch("/auth/account/change/email"))
        .header(ContentType::JSON)
        .body(
            json!({
                "email": format!("{}@valid.com", TestHarness::rand_string()),
                "current_password": VICTIM_PASSWORD,
            })
            .to_string(),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Unauthorized, "change_email");
    pair.assert_unchanged("change_email", &before).await;
    pair.assert_ticket_kept("change_email").await;
}

#[test]
fn foreign_ticket_delete_account() {
    rt().block_on(foreign_ticket_delete_account_case())
}

/// POST /auth/account/delete would start the victim's account deletion.
async fn foreign_ticket_delete_account_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.post("/auth/account/delete"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "delete_account");
    let account = pair.victim_account().await;
    assert!(
        account.deletion.is_none(),
        "delete_account: deletion was started"
    );
    assert!(
        !account.disabled,
        "delete_account: the account was disabled"
    );
    pair.assert_unchanged("delete_account", &before).await;
    pair.assert_ticket_kept("delete_account").await;
}

#[test]
fn foreign_ticket_disable_account() {
    rt().block_on(foreign_ticket_disable_account_case())
}

/// POST /auth/account/disable would disable the victim and end every session.
async fn foreign_ticket_disable_account_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.post("/auth/account/disable"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "disable_account");
    assert!(
        !pair.victim_account().await.disabled,
        "disable_account: the account was disabled"
    );
    pair.assert_unchanged("disable_account", &before).await;
    pair.assert_ticket_kept("disable_account").await;
}

#[test]
fn foreign_ticket_session_revoke() {
    rt().block_on(foreign_ticket_session_revoke_case())
}

/// DELETE /auth/session/:id would end the victim's other session.
async fn foreign_ticket_session_revoke_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(
            pair.harness
                .client
                .delete(format!("/auth/session/{}", pair.victim_other_session.id)),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "session revoke");
    assert!(
        pair.harness
            .db
            .fetch_session(&pair.victim_other_session.id)
            .await
            .is_ok(),
        "session revoke: the victim's other session was ended"
    );
    pair.assert_unchanged("session revoke", &before).await;
    pair.assert_ticket_kept("session revoke").await;
}

#[test]
fn foreign_ticket_session_revoke_all() {
    rt().block_on(foreign_ticket_session_revoke_all_case())
}

/// DELETE /auth/session/all would log the victim out everywhere but the
/// attacker's copy of the session.
async fn foreign_ticket_session_revoke_all_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.delete("/auth/session/all"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "session revoke_all");
    assert!(
        pair.harness
            .db
            .fetch_session(&pair.victim_other_session.id)
            .await
            .is_ok(),
        "session revoke_all: the victim's other session was ended"
    );
    pair.assert_unchanged("session revoke_all", &before).await;
    pair.assert_ticket_kept("session revoke_all").await;
}

#[test]
fn foreign_ticket_revoke_device() {
    rt().block_on(foreign_ticket_revoke_device_case())
}

/// DELETE /e2ee/keys/:device_id would revoke the victim's E2EE device.
async fn foreign_ticket_revoke_device_case() {
    let pair = pair().await;
    let device = publish_device(
        &pair.harness,
        &pair.victim.id,
        &pair.victim_session.token,
        1,
    )
    .await;
    let before = victim_state(&pair).await;
    assert_eq!(before.devices, vec![device.device_id.clone()]);

    let status = pair
        .forged(
            pair.harness
                .client
                .delete(format!("/e2ee/keys/{}", device.device_id)),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "revoke_device");
    assert!(
        pair.harness
            .db
            .fetch_e2ee_identity(&pair.victim_user.id, &device.device_id)
            .await
            .is_ok(),
        "revoke_device: the victim's device was revoked"
    );
    pair.assert_unchanged("revoke_device", &before).await;
    pair.assert_ticket_kept("revoke_device").await;
}

#[test]
fn foreign_ticket_publish_keys() {
    rt().block_on(foreign_ticket_publish_keys_case())
}

/// PUT /e2ee/keys with a new device would enroll an attacker-held E2EE
/// device on the victim's account. The route takes `Option<ValidatedTicket>`;
/// with no ticket a first publication is InvalidToken (401).
async fn foreign_ticket_publish_keys_case() {
    let pair = pair().await;
    let before = victim_state(&pair).await;
    assert!(before.devices.is_empty());
    let device = TestDevice::new();

    let status = pair
        .forged(pair.harness.client.put("/e2ee/keys"))
        .header(ContentType::JSON)
        .body(serde_json::to_string(&device.bundle(1)).unwrap())
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Unauthorized, "publish_keys");
    assert!(
        pair.harness
            .db
            .fetch_e2ee_identity(&pair.victim_user.id, &device.device_id)
            .await
            .is_err(),
        "publish_keys: a device was enrolled on the victim's account"
    );
    pair.assert_unchanged("publish_keys", &before).await;
    pair.assert_ticket_kept("publish_keys").await;
}

#[test]
fn foreign_ticket_get_backup() {
    rt().block_on(foreign_ticket_get_backup_case())
}

/// GET /e2ee/backup checks the ticket's account itself (M8); the guard now
/// refuses first, with 403, and without consuming the ticket.
async fn foreign_ticket_get_backup_case() {
    let pair = pair().await;
    let device = publish_device(
        &pair.harness,
        &pair.victim.id,
        &pair.victim_session.token,
        1,
    )
    .await;
    put_backup(
        &pair.harness,
        &pair.victim_session,
        &pair.victim_user.id,
        &device.device_id,
    )
    .await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.get("/e2ee/backup"))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "get_backup");
    assert!(pair
        .harness
        .db
        .fetch_e2ee_backup(&pair.victim_user.id, &device.device_id)
        .await
        .expect("backup lookup")
        .is_some());
    pair.assert_unchanged("get_backup", &before).await;
    pair.assert_ticket_kept("get_backup").await;
}

#[test]
fn foreign_ticket_delete_backup() {
    rt().block_on(foreign_ticket_delete_backup_case())
}

/// DELETE /e2ee/backup/:device_id would destroy the victim's recovery path.
/// Like get_backup it checks the ticket's account itself; the guard refuses
/// first.
async fn foreign_ticket_delete_backup_case() {
    let pair = pair().await;
    let device = publish_device(
        &pair.harness,
        &pair.victim.id,
        &pair.victim_session.token,
        1,
    )
    .await;
    put_backup(
        &pair.harness,
        &pair.victim_session,
        &pair.victim_user.id,
        &device.device_id,
    )
    .await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(
            pair.harness
                .client
                .delete(format!("/e2ee/backup/{}", device.device_id)),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "delete_backup");
    assert!(
        pair.harness
            .db
            .fetch_e2ee_backup(&pair.victim_user.id, &device.device_id)
            .await
            .expect("backup lookup")
            .is_some(),
        "delete_backup: the victim's backup was deleted"
    );
    pair.assert_unchanged("delete_backup", &before).await;
    pair.assert_ticket_kept("delete_backup").await;
}

#[test]
fn foreign_ticket_set_e2ee_only() {
    rt().block_on(foreign_ticket_set_e2ee_only_case())
}

/// PUT /e2ee/only with `enabled: false` would turn the victim's
/// Encrypted-only setting off. Turning it off needs nothing but the ticket,
/// so the refusal can only come from the binding.
async fn foreign_ticket_set_e2ee_only_case() {
    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                e2ee_only: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the victim is Encrypted-only");
    let before = victim_state(&pair).await;

    let status = pair
        .forged(
            pair.harness
                .client
                .put("/e2ee/only")
                .header(ContentType::JSON)
                .body(json!({ "enabled": false }).to_string()),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "set_e2ee_only");
    assert!(
        pair.harness
            .db
            .fetch_user(&pair.victim_user.id)
            .await
            .expect("victim `User`")
            .e2ee_only,
        "set_e2ee_only: the victim's setting was turned off"
    );
    pair.assert_unchanged("set_e2ee_only", &before).await;
    pair.assert_ticket_kept("set_e2ee_only").await;
}

#[test]
fn foreign_ticket_clear_dm_mark() {
    rt().block_on(foreign_ticket_clear_dm_mark_case())
}

/// DELETE /e2ee/dm_marks/:channel_id would take the encrypted mark off the
/// victim's direct message. The victim has no E2EE device, so the route
/// itself allows the clear from this session: the refusal can only come
/// from the binding, as the closing control shows. E2EE and
/// `[features.e2ee] dm_mark` are switched on before the harness reads the
/// config (once per process: nextest).
///
/// Fails if: the route loses its `ValidatedTicket` guard, or the guard
/// accepts a ticket of another account.
async fn foreign_ticket_clear_dm_mark_case() {
    revolt_config::overwrite_config(|settings| {
        settings.features.e2ee_enabled = true;
        settings.features.e2ee.dm_mark = true;
    })
    .await;

    let pair = pair().await;
    let db = &pair.harness.db;

    // A marked direct message between the two accounts
    let channel_id = ulid::Ulid::new().to_string();
    let recipients = vec![pair.victim.id.clone(), pair.attacker_user.id.clone()];
    db.insert_channel(&revolt_database::Channel::DirectMessage {
        id: channel_id.clone(),
        active: true,
        recipients: recipients.clone(),
        last_message_id: None,
    })
    .await
    .expect("the direct message");
    let mark = revolt_database::E2EEDmMark {
        id: channel_id.clone(),
        recipients,
        marked_at: iso8601_timestamp::Timestamp::from_unix_timestamp_ms(
            iso8601_timestamp::Timestamp::now_utc().to_unix_timestamp_ms(),
        ),
    };
    assert!(
        db.set_e2ee_dm_mark(&mark).await.expect("the mark"),
        "setup: a fresh mark"
    );
    let path = format!("/e2ee/dm_marks/{}", channel_id);
    let before = victim_state(&pair).await;
    assert!(before.devices.is_empty(), "setup: the victim has no device");

    let status = pair
        .forged(pair.harness.client.delete(path.clone()))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "clear_dm_mark");
    assert_eq!(
        db.fetch_e2ee_dm_mark(&channel_id)
            .await
            .expect("the mark read"),
        Some(mark),
        "clear_dm_mark: the victim's mark was cleared"
    );
    pair.assert_unchanged("clear_dm_mark", &before).await;
    pair.assert_ticket_kept("clear_dm_mark").await;

    // The control: the victim's own ticket clears it (no device: allowed)
    let own = saved_ticket(&pair.harness, &pair.victim.id, true).await;
    let status = with_ticket(pair.harness.client.delete(path), &pair.victim_session, &own)
        .dispatch()
        .await
        .status();

    assert_eq!(
        status,
        Status::NoContent,
        "clear_dm_mark: the victim's own ticket"
    );
    assert_eq!(
        db.fetch_e2ee_dm_mark(&channel_id)
            .await
            .expect("the mark read"),
        None
    );
}

#[test]
fn foreign_ticket_device_ledger() {
    rt().block_on(foreign_ticket_device_ledger_case())
}

/// PUT /e2ee/device_ledger with a first statement creates the account's
/// device ledger. The route takes `Option<ValidatedTicket>`; with no ticket
/// a first statement for an account that has no ledger is InvalidToken
/// (401). Account A has one published device, bound to the session that
/// sends the statement, and the statement is a valid first one, so a ticket
/// of A's own is all that is missing: the same request with one is stored,
/// as the second half shows. The ticket sent first belongs to account B and
/// is still there afterwards. E2EE and `[features.e2ee] device_ledger` are
/// switched on before the harness reads the config (once per process:
/// nextest).
async fn foreign_ticket_device_ledger_case() {
    use crate::routes::e2ee::device_ledger_test_support::{genesis, member, put_ledger};

    revolt_config::overwrite_config(|settings| {
        settings.features.e2ee_enabled = true;
        settings.features.e2ee.device_ledger = true;
    })
    .await;

    let harness = TestHarness::new().await;
    let db = &harness.db;

    // Account A: one session, and one published device bound to it
    let a = member(&harness).await;
    let a_id = a.user.id.clone();
    let devices = db
        .fetch_e2ee_identities(&a_id)
        .await
        .expect("A's E2EE devices");
    assert_eq!(devices.len(), 1, "setup: A has one published device");
    assert_eq!(devices[0].device_id, a.device.device_id);
    assert!(
        db.fetch_e2ee_device_ledger_head(&a_id)
            .await
            .expect("the ledger read")
            .is_none(),
        "setup: A has no ledger"
    );

    // Account B, and a ticket validated for it
    let (b, _, _) = harness.new_user().await;
    let b_ticket = saved_ticket(&harness, &b.id, true).await;
    assert!(ticket_exists(&harness, &b_ticket).await);

    let first = genesis(&a_id, &a.device);

    let (status, body) =
        put_ledger(&harness, &a.token, Some(b_ticket.token.as_str()), &first).await;

    assert_eq!(status, Status::Unauthorized, "device_ledger: {body}");
    assert_eq!(body["type"], "InvalidToken", "device_ledger: {body}");
    assert!(
        db.fetch_e2ee_device_ledger_head(&a_id)
            .await
            .expect("the ledger read")
            .is_none(),
        "device_ledger: a ledger was created for A"
    );
    assert!(
        ticket_exists(&harness, &b_ticket).await,
        "device_ledger: B's ticket was consumed by a request it could not authorize"
    );

    // The same statement with A's own ticket is stored
    let own = saved_ticket(&harness, &a_id, true).await;
    let (status, body) = put_ledger(&harness, &a.token, Some(own.token.as_str()), &first).await;

    assert_eq!(status, Status::Ok, "device_ledger: A's own ticket: {body}");
    assert_eq!(body["unchanged"], false, "device_ledger: {body}");
    let stored = db
        .fetch_e2ee_device_ledger_head(&a_id)
        .await
        .expect("the ledger read")
        .expect("device_ledger: A's ledger exists");
    assert_eq!(stored.seq, 1);
    assert_eq!(stored.statements.len(), 1);
    assert_eq!(stored.statements[0].body, first.body);
    assert_eq!(stored.statements[0].signature, first.signature);
    assert_eq!(body["seq"], json!(1), "device_ledger: {body}");
    assert_eq!(body["root"], stored.root, "device_ledger: {body}");
    assert_eq!(body["hash"], stored.head_hash, "device_ledger: {body}");
    assert!(
        !ticket_exists(&harness, &own).await,
        "a validated ticket is consumed on use"
    );
}

#[test]
fn foreign_ticket_server_edit() {
    rt().block_on(foreign_ticket_server_edit_case())
}

/// PATCH /servers/:id with `owner` would hand the victim's server to the
/// attacker, a member of it. The route takes `Option<ValidatedTicket>`; an
/// ownership transfer with no ticket is InvalidCredentials (401).
async fn foreign_ticket_server_edit_case() {
    let pair = pair().await;
    let (server, _) = pair.harness.new_server(&pair.victim_user).await;
    Member::create(&pair.harness.db, &server, &pair.attacker_user, None)
        .await
        .expect("the attacker joins the victim's server");
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.patch(format!("/servers/{}", server.id)))
        .header(ContentType::JSON)
        .body(json!({ "owner": pair.attacker_user.id }).to_string())
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Unauthorized, "server_edit");
    assert_eq!(
        pair.harness
            .db
            .fetch_server(&server.id)
            .await
            .expect("`Server`")
            .owner,
        pair.victim_user.id,
        "server_edit: the server changed hands"
    );
    pair.assert_unchanged("server_edit", &before).await;
    pair.assert_ticket_kept("server_edit").await;
}

#[test]
fn foreign_ticket_protected_entitlement_grant() {
    rt().block_on(foreign_ticket_protected_entitlement_grant_case())
}

/// PUT /channels/:id/protected_entitlement would grant a free entitlement
/// into another owner's server as the victim (staff). Outside a server the
/// caller created the route takes `Option<ValidatedTicket>`; with none it
/// is InvalidCredentials (401). The victim is promoted and the body is
/// valid, so the refusal can only come from the binding.
async fn foreign_ticket_protected_entitlement_grant_case() {
    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");
    let (_, channel) = pair
        .harness
        .new_protectable_channel(&pair.attacker_user)
        .await;
    let before = victim_state(&pair).await;

    let status = pair
        .forged(
            pair.harness
                .client
                .put(format!("/channels/{}/protected_entitlement", channel.id()))
                .header(ContentType::JSON)
                .body(json!({ "slot_cap": 100 }).to_string()),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Unauthorized, "protected_entitlement_grant");
    assert!(
        pair.harness
            .db
            .fetch_channel_entitlement(channel.id())
            .await
            .expect("entitlement read")
            .is_none(),
        "protected_entitlement_grant: the forged grant was written"
    );
    pair.assert_unchanged("protected_entitlement_grant", &before)
        .await;
    pair.assert_ticket_kept("protected_entitlement_grant").await;
}

#[test]
fn foreign_ticket_admin_prot_adjust() {
    rt().block_on(foreign_ticket_admin_prot_adjust_case())
}

/// POST /admin/prot/adjust would credit the attacker's wallet as the victim.
/// The victim is promoted to staff and the body and reason are valid, so the
/// refusal can only come from the binding.
async fn foreign_ticket_admin_prot_adjust_case() {
    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");
    let before = victim_state(&pair).await;

    let body = json!({ "user": pair.attacker_user.id, "amount": 5000, "nonce": "forged" });
    let status = pair
        .forged(
            pair.harness
                .client
                .post("/admin/prot/adjust")
                .header(ContentType::JSON)
                .header(Header::new("X-Audit-Log-Reason", "goodwill"))
                .body(body.to_string()),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "admin_prot_adjust");
    assert!(
        pair.harness
            .db
            .fetch_prot_entry_by_key(&prot_key_admin(&pair.victim_user.id, "forged"))
            .await
            .expect("ledger read")
            .is_none(),
        "admin_prot_adjust: the forged adjustment was written"
    );
    assert!(
        pair.harness
            .db
            .fetch_prot_account(&prot_user_account(&pair.attacker_user.id))
            .await
            .expect("account read")
            .is_none(),
        "admin_prot_adjust: the attacker's wallet was credited"
    );
    pair.assert_unchanged("admin_prot_adjust", &before).await;
    pair.assert_ticket_kept("admin_prot_adjust").await;
}

#[test]
fn foreign_ticket_admin_prot_orders() {
    rt().block_on(foreign_ticket_admin_prot_orders_case())
}

/// GET /admin/prot/orders/:id would read an order's Prot as the victim. With
/// the binding gone the handler answers 404 for this unknown id; the guard
/// must refuse first.
async fn foreign_ticket_admin_prot_orders_case() {
    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");
    let before = victim_state(&pair).await;

    let status = pair
        .forged(
            pair.harness
                .client
                .get(format!("/admin/prot/orders/{}", ulid::Ulid::new()))
                .header(Header::new("X-Audit-Log-Reason", "check")),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "admin_prot_orders");
    pair.assert_unchanged("admin_prot_orders", &before).await;
    pair.assert_ticket_kept("admin_prot_orders").await;
}

#[test]
fn foreign_ticket_change_username() {
    rt().block_on(foreign_ticket_change_username_case())
}

/// PATCH /users/@me/username takes `Option<ValidatedTicket>` and reads it
/// only for an account that has no password, where the ticket is the whole
/// proof. So the victim here has none (the body carries the old one all the
/// same). The guard yields no ticket: InvalidCredentials (401). The closing
/// control sends the victim's own ticket, so the refusal was the binding's.
///
/// Fails if: `Option<ValidatedTicket>` yields a ticket of another account,
/// or the route lets a `password_absent` account through without one.
async fn foreign_ticket_change_username_case() {
    let pair = pair().await;
    let db = &pair.harness.db;

    let mut victim = pair.victim_account().await;
    victim.password_absent = true;
    victim.save(db).await.expect("victim without a password");

    let before = victim_state(&pair).await;
    let username = pair.victim_user.username.clone();
    let body = json!({
        "username": TestHarness::rand_string(),
        "password": VICTIM_PASSWORD,
    })
    .to_string();

    let status = pair
        .forged(pair.harness.client.patch("/users/@me/username"))
        .header(ContentType::JSON)
        .body(body.clone())
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Unauthorized, "change_username");
    assert_eq!(
        db.fetch_user(&pair.victim_user.id)
            .await
            .expect("victim `User`")
            .username,
        username,
        "change_username: the victim was renamed"
    );
    pair.assert_unchanged("change_username", &before).await;
    pair.assert_ticket_kept("change_username").await;

    // The control: the same request with the victim's own ticket
    let own = saved_ticket(&pair.harness, &pair.victim.id, true).await;
    let status = with_ticket(
        pair.harness.client.patch("/users/@me/username"),
        &pair.victim_session,
        &own,
    )
    .header(ContentType::JSON)
    .body(body)
    .dispatch()
    .await
    .status();

    assert_eq!(status, Status::Ok, "change_username: the victim's own ticket");
    assert_ne!(
        db.fetch_user(&pair.victim_user.id)
            .await
            .expect("victim `User`")
            .username,
        username
    );
}

/// The one origin `pair_with_passkeys` configures
const PASSKEY_ORIGIN: &str = "https://app.sloga.gg";

/// `pair()` with passkeys switched on. The switch is process-wide and set
/// once, before the harness reads the config: every test that calls this
/// needs its own process (nextest).
async fn pair_with_passkeys() -> Pair {
    revolt_config::overwrite_config(|settings| {
        let passkeys = &mut settings.features.passkeys;
        passkeys.available = true;
        passkeys.rp_id = "app.sloga.gg".to_string();
        passkeys.origins = vec![PASSKEY_ORIGIN.to_string()];
    })
    .await;

    let pair = pair().await;
    passkey::assert_available()
        .await
        .expect("setup: passkeys are on");
    pair
}

#[test]
fn foreign_ticket_passkey_register_finish() {
    rt().block_on(foreign_ticket_passkey_register_finish_case())
}

/// POST /auth/passkey/register/finish takes `Option<ValidatedTicket>`. The
/// guard yields no ticket, and the victim (authenticator code on) may not
/// add a passkey without one: NotPrivileged (403), before the verifier sees
/// the ceremony. The ceremony is a real one started on the victim's session
/// (the start step takes no ticket), so the ticket is all that is missing,
/// as the closing control shows.
///
/// Fails if: `Option<ValidatedTicket>` yields a ticket of another account,
/// or the finish step stores a passkey before its gate.
async fn foreign_ticket_passkey_register_finish_case() {
    const FINISH: &str = "/auth/passkey/register/finish";

    let pair = pair_with_passkeys().await;
    let db = &pair.harness.db;
    let before = victim_state(&pair).await;

    let response = pair
        .harness
        .client
        .post("/auth/passkey/register/start")
        .header(Header::new(
            "x-session-token",
            pair.victim_session.token.clone(),
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "setup: register/start");
    let started = response
        .into_json::<v0::ResponsePasskeyOptions>()
        .await
        .expect("`ResponsePasskeyOptions`");

    // The attacker's own authenticator answers the victim's challenge
    let credential = SoftPasskey::new().create(&started.options, PASSKEY_ORIGIN);
    let body = json!({
        "challenge_id": started.challenge_id,
        "credential": credential,
        "name": "Planted",
    })
    .to_string();

    let status = pair
        .forged(pair.harness.client.post(FINISH))
        .header(ContentType::JSON)
        .body(body.clone())
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "passkey register/finish");
    assert_eq!(
        db.count_passkeys(&pair.victim.id).await.expect("count"),
        0,
        "passkey register/finish: a passkey was planted on the victim"
    );
    pair.assert_unchanged("passkey register/finish", &before)
        .await;
    pair.assert_ticket_kept("passkey register/finish").await;

    // The control: the same ceremony with the victim's own ticket is stored
    let own = saved_ticket(&pair.harness, &pair.victim.id, true).await;
    let status = with_ticket(pair.harness.client.post(FINISH), &pair.victim_session, &own)
        .header(ContentType::JSON)
        .body(body)
        .dispatch()
        .await
        .status();

    assert_eq!(
        status,
        Status::Ok,
        "passkey register/finish: the victim's own ticket"
    );
    assert_eq!(db.count_passkeys(&pair.victim.id).await.expect("count"), 1);
}

#[test]
fn foreign_ticket_passkey_remove() {
    rt().block_on(foreign_ticket_passkey_remove_case())
}

/// DELETE /auth/passkey/<id> would remove the victim's passkey.
///
/// Fails if: the route loses its `ValidatedTicket` guard, or the guard
/// accepts a ticket of another account.
async fn foreign_ticket_passkey_remove_case() {
    let pair = pair_with_passkeys().await;
    let db = &pair.harness.db;

    // Listed and removable; its credential is never verified here
    let stored = Passkey::new(
        pair.victim.id.clone(),
        format!("credential-{}", TestHarness::rand_string()),
        // A v4 UUID, as the verifier stores and parses it
        webauthn_rs::prelude::Uuid::new_v4().to_string(),
        "{}".to_string(),
        "Phone".to_string(),
    );
    db.insert_passkey(&stored).await.expect("victim's passkey");
    let path = format!("/auth/passkey/{}", stored.id);
    let before = victim_state(&pair).await;

    let status = pair
        .forged(pair.harness.client.delete(path.clone()))
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "passkey remove");
    assert!(
        db.fetch_passkey(&pair.victim.id, &stored.id).await.is_ok(),
        "passkey remove: the victim's passkey was removed"
    );
    pair.assert_unchanged("passkey remove", &before).await;
    pair.assert_ticket_kept("passkey remove").await;

    // The control: the victim's own ticket removes it
    let own = saved_ticket(&pair.harness, &pair.victim.id, true).await;
    let status = with_ticket(
        pair.harness.client.delete(path),
        &pair.victim_session,
        &own,
    )
    .dispatch()
    .await
    .status();

    assert_eq!(
        status,
        Status::NoContent,
        "passkey remove: the victim's own ticket"
    );
    assert_eq!(db.count_passkeys(&pair.victim.id).await.expect("count"), 0);
}

#[test]
fn foreign_ticket_email_add_start() {
    rt().block_on(foreign_ticket_email_add_start_case())
}

/// Mails maildev holds for `mailbox`
async fn mails_to(mailbox: &str) -> usize {
    reqwest::Client::new()
        .get("http://localhost:14080/api/email")
        .send()
        .await
        .expect("maildev unreachable on :14080")
        .json::<Vec<crate::util::test::Mail>>()
        .await
        .expect("`Vec<Mail>`")
        .into_iter()
        .filter(|mail| mail.envelope.to.iter().any(|to| to.address == mailbox))
        .count()
}

/// POST /auth/account/email/add/start would mail a code that puts the
/// attacker's address on the victim's account (an account with no email,
/// as only those may add one).
///
/// Fails if: the route loses its `ValidatedTicket` guard, or the guard
/// accepts a ticket of another account.
async fn foreign_ticket_email_add_start_case() {
    revolt_config::overwrite_config(|settings| {
        let passkeys = &mut settings.features.passkeys;
        passkeys.available = true;
        passkeys.signup = true;
    })
    .await;

    let harness = TestHarness::new().await;
    passkey::assert_available()
        .await
        .expect("setup: passkeys are on");
    crate::util::passkey_signup::assert_signup_on()
        .await
        .expect("setup: passkey sign-up is on");

    let (victim, victim_session, _) = harness.new_no_email_user().await;
    let (attacker, _, _) = harness.new_user().await;
    let attacker_ticket = saved_ticket(&harness, &attacker.id, true).await;

    let start = |email: &str| {
        harness
            .client
            .post("/auth/account/email/add/start")
            .header(ContentType::JSON)
            .body(json!({ "email": email }).to_string())
    };

    let forged_address = format!("{}@validemail.com", TestHarness::rand_string());
    let status = with_ticket(start(&forged_address), &victim_session, &attacker_ticket)
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "email add start");
    assert!(
        ticket_exists(&harness, &attacker_ticket).await,
        "email add start: the attacker's ticket was consumed by a request it could not authorize"
    );

    // The control: the victim's own ticket mails a code. It also marks the
    // moment: a mail for the forged request would be in maildev by now.
    let own = saved_ticket(&harness, &victim.id, true).await;
    let own_address = format!("{}@validemail.com", TestHarness::rand_string());
    let status = with_ticket(start(&own_address), &victim_session, &own)
        .dispatch()
        .await
        .status();
    assert_eq!(
        status,
        Status::NoContent,
        "email add start: the victim's own ticket"
    );
    harness.assert_email(&own_address).await;

    assert_eq!(
        mails_to(&forged_address).await,
        0,
        "email add start: a code was mailed for the forged request"
    );
    let stored = harness
        .db
        .fetch_account(&victim.id)
        .await
        .expect("victim `Account`");
    assert!(
        stored.email_absent,
        "email add start: the victim's account gained an email"
    );
}

#[test]
fn foreign_ticket_admin_prot_terminate() {
    rt().block_on(foreign_ticket_admin_prot_terminate_case())
}

/// POST /admin/prot/tanks/:id/terminate would end a channel's tank and
/// forfeit its Prot as the victim. With the binding gone the handler
/// answers 404 for this unknown id; the guard must refuse first.
async fn foreign_ticket_admin_prot_terminate_case() {
    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");
    let before = victim_state(&pair).await;

    let status = pair
        .forged(
            pair.harness
                .client
                .post(format!("/admin/prot/tanks/{}/terminate", ulid::Ulid::new()))
                .header(Header::new("X-Audit-Log-Reason", "abuse")),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "admin_prot_terminate");
    pair.assert_unchanged("admin_prot_terminate", &before).await;
    pair.assert_ticket_kept("admin_prot_terminate").await;
}

#[test]
fn foreign_ticket_admin_server_terminate() {
    rt().block_on(foreign_ticket_admin_server_terminate_case())
}

/// POST /admin/servers/:id/terminate would end a Protected server as the
/// victim. With the binding gone the handler answers 404 for this unknown
/// id; the guard must refuse first.
async fn foreign_ticket_admin_server_terminate_case() {
    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");
    let before = victim_state(&pair).await;

    let status = pair
        .forged(
            pair.harness
                .client
                .post(format!("/admin/servers/{}/terminate", ulid::Ulid::new()))
                .header(Header::new("X-Audit-Log-Reason", "abuse")),
        )
        .dispatch()
        .await
        .status();

    assert_eq!(status, Status::Forbidden, "admin_server_terminate");
    pair.assert_unchanged("admin_server_terminate", &before)
        .await;
    pair.assert_ticket_kept("admin_server_terminate").await;
}

#[test]
fn foreign_ticket_admin_prot_store() {
    rt().block_on(foreign_ticket_admin_prot_store_case())
}

/// POST /admin/prot/store/:id/assign would credit an unbound store purchase
/// to the attacker's wallet as the victim, and GET /admin/prot/store/:id
/// would read it. The victim is promoted to staff, the purchase is
/// assignable and Play shows it paid, so the refusal can only come from the
/// binding.
async fn foreign_ticket_admin_prot_store_case() {
    use revolt_database::{
        build_store_move, now_ms, plan_store_move, prot_store_key_purchase, ProtStoreEvent,
        ProtStorePlay, ProtStorePurchase, ProtStoreVerdict,
    };
    use revolt_payments::store::{
        PlayLineItem, PlayOfferDetails, PlayPurchase, PlayStateContext,
        PLAY_PURCHASE_STATE_PURCHASED,
    };
    use sha2::{Digest, Sha256};

    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");
    let before = victim_state(&pair).await;

    // An unbound Play purchase, written as the engine writes one
    let token = format!("binding-token.{}", ulid::Ulid::new());
    let hash: String = Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = now_ms();
    let seed = ProtStorePurchase {
        id: format!("play:{hash}"),
        store: v0::ProtStore::Play,
        user_id: None,
        intent_id: None,
        product_id: "gg.sloga.prot.p5".to_string(),
        prot: 500,
        quantity: 1,
        environment: v0::ProtStoreEnvironment::Production,
        storefront: None,
        country: None,
        state: v0::ProtStoreState::Rejected,
        reject_reason: None,
        hold_reason: None,
        refund_gen: 0,
        refunds: vec![],
        unreinstated_reversals: 0,
        apple: None,
        play: Some(ProtStorePlay {
            purchase_token: token.clone(),
            order_id: None,
            obfuscated_account_id: None,
            consumed_at: None,
            test: false,
            region_code: None,
        }),
        credited_at: None,
        unconsumed: None,
        revoked_at: None,
        revocation_reason: None,
        assigned_by: None,
        needs_action: None,
        alerted: vec![],
        created_at: now,
        updated_at: now,
        version: 0,
    };
    let event = ProtStoreEvent::Seen(ProtStoreVerdict::Reject {
        reason: v0::ProtStoreRejectReason::Unbound,
        user_id: None,
        intent_id: None,
    });
    let plan = plan_store_move(None, &event, 0);
    let m = build_store_move(None, &seed, &event, &plan, 0, now).expect("a move");
    pair.harness
        .db
        .apply_store_purchase_move(&m)
        .await
        .expect("store move");
    let row = pair
        .harness
        .db
        .fetch_prot_store_purchase(&seed.id)
        .await
        .expect("row read")
        .expect("the row");
    pair.harness.play.set_purchase(
        &token,
        Ok(PlayPurchase {
            product_line_item: vec![PlayLineItem {
                product_id: "gg.sloga.prot.p5".to_string(),
                product_offer_details: PlayOfferDetails::default(),
            }],
            purchase_state_context: PlayStateContext {
                purchase_state: PLAY_PURCHASE_STATE_PURCHASED.to_string(),
            },
            test_purchase_context: None,
            order_id: None,
            obfuscated_external_account_id: None,
            region_code: None,
            purchase_completion_time: None,
            acknowledgement_state: None,
        }),
    );

    let body = json!({ "user_id": pair.attacker_user.id });
    let status = pair
        .forged(
            pair.harness
                .client
                .post(format!("/admin/prot/store/{}/assign", row.id))
                .header(ContentType::JSON)
                .header(Header::new("X-Audit-Log-Reason", "goodwill"))
                .body(body.to_string()),
        )
        .dispatch()
        .await
        .status();
    assert_eq!(status, Status::Forbidden, "admin_prot_store assign");

    let status = pair
        .forged(
            pair.harness
                .client
                .get(format!("/admin/prot/store/{}", row.id))
                .header(Header::new("X-Audit-Log-Reason", "check")),
        )
        .dispatch()
        .await
        .status();
    assert_eq!(status, Status::Forbidden, "admin_prot_store read");

    assert!(
        pair.harness
            .db
            .fetch_prot_entry_by_key(&prot_store_key_purchase(&row.id))
            .await
            .expect("ledger read")
            .is_none(),
        "admin_prot_store: the purchase was credited"
    );
    assert!(
        pair.harness
            .db
            .fetch_prot_account(&prot_user_account(&pair.attacker_user.id))
            .await
            .expect("account read")
            .is_none(),
        "admin_prot_store: the attacker's wallet was credited"
    );
    assert_eq!(
        pair.harness
            .db
            .fetch_prot_store_purchase(&row.id)
            .await
            .expect("row read"),
        Some(row),
        "admin_prot_store: the purchase moved"
    );
    assert!(
        pair.harness.play.calls().is_empty(),
        "admin_prot_store: the store was asked"
    );
    pair.assert_unchanged("admin_prot_store", &before).await;
    pair.assert_ticket_kept("admin_prot_store").await;
}

#[test]
fn foreign_ticket_admin_prot_store_release() {
    rt().block_on(foreign_ticket_admin_prot_store_release_case())
}

/// POST /admin/prot/store/:id/release (R63/R64) would credit the attacker's
/// own purchase held over the wallet cap, as the victim. The victim is
/// promoted to staff, the hold is releasable and Play shows it paid, so the
/// refusal can only come from the binding.
async fn foreign_ticket_admin_prot_store_release_case() {
    use revolt_database::{
        build_store_move, now_ms, plan_store_move, prot_store_key_purchase, ProtStoreEvent,
        ProtStoreIntent, ProtStorePlay, ProtStorePurchase, ProtStoreVerdict,
    };
    use revolt_payments::store::{
        PlayLineItem, PlayOfferDetails, PlayPurchase, PlayStateContext,
        PLAY_PURCHASE_STATE_PURCHASED,
    };
    use sha2::{Digest, Sha256};

    let mut pair = pair().await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");
    let before = victim_state(&pair).await;

    // The attacker's Play purchase, held over the cap as the engine holds one
    let token = format!("binding-release.{}", ulid::Ulid::new());
    let hash: String = Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = now_ms();
    let intent = ProtStoreIntent {
        id: ulid::Ulid::new().to_string(),
        user_id: Some(pair.attacker_user.id.clone()),
        store: v0::ProtStore::Play,
        product_id: "gg.sloga.prot.p5".to_string(),
        prot: 500,
        token: format!("binding-intent.{}", ulid::Ulid::new()),
        state: v0::ProtStoreIntentState::Open,
        purchase_id: None,
        created_at: now,
        expires_at: now + 86_400_000,
    };
    pair.harness
        .db
        .insert_prot_store_intent(&intent)
        .await
        .expect("intent");
    let seed = ProtStorePurchase {
        id: format!("play:{hash}"),
        store: v0::ProtStore::Play,
        user_id: None,
        intent_id: None,
        product_id: "gg.sloga.prot.p5".to_string(),
        prot: 500,
        quantity: 1,
        environment: v0::ProtStoreEnvironment::Production,
        storefront: None,
        country: None,
        state: v0::ProtStoreState::Rejected,
        reject_reason: None,
        hold_reason: None,
        refund_gen: 0,
        refunds: vec![],
        unreinstated_reversals: 0,
        apple: None,
        play: Some(ProtStorePlay {
            purchase_token: token.clone(),
            order_id: None,
            obfuscated_account_id: None,
            consumed_at: None,
            test: false,
            region_code: None,
        }),
        credited_at: None,
        unconsumed: None,
        revoked_at: None,
        revocation_reason: None,
        assigned_by: None,
        needs_action: None,
        alerted: vec![],
        created_at: now,
        updated_at: now,
        version: 0,
    };
    let event = ProtStoreEvent::Seen(ProtStoreVerdict::Hold {
        user_id: pair.attacker_user.id.clone(),
        intent_id: intent.id.clone(),
        reason: v0::ProtStoreHoldReason::OverCap,
    });
    let plan = plan_store_move(None, &event, 0);
    let m = build_store_move(None, &seed, &event, &plan, 0, now).expect("a move");
    pair.harness
        .db
        .apply_store_purchase_move(&m)
        .await
        .expect("store move");
    let row = pair
        .harness
        .db
        .fetch_prot_store_purchase(&seed.id)
        .await
        .expect("row read")
        .expect("the row");
    assert_eq!(row.hold_reason, Some(v0::ProtStoreHoldReason::OverCap));
    pair.harness.play.set_purchase(
        &token,
        Ok(PlayPurchase {
            product_line_item: vec![PlayLineItem {
                product_id: "gg.sloga.prot.p5".to_string(),
                product_offer_details: PlayOfferDetails::default(),
            }],
            purchase_state_context: PlayStateContext {
                purchase_state: PLAY_PURCHASE_STATE_PURCHASED.to_string(),
            },
            test_purchase_context: None,
            order_id: None,
            obfuscated_external_account_id: None,
            region_code: None,
            purchase_completion_time: None,
            acknowledgement_state: None,
        }),
    );

    let status = pair
        .forged(
            pair.harness
                .client
                .post(format!("/admin/prot/store/{}/release", row.id))
                .header(Header::new("X-Audit-Log-Reason", "goodwill")),
        )
        .dispatch()
        .await
        .status();
    assert_eq!(status, Status::Forbidden, "admin_prot_store release");

    assert!(
        pair.harness
            .db
            .fetch_prot_entry_by_key(&prot_store_key_purchase(&row.id))
            .await
            .expect("ledger read")
            .is_none(),
        "admin_prot_store release: the purchase was credited"
    );
    assert!(
        pair.harness
            .db
            .fetch_prot_account(&prot_user_account(&pair.attacker_user.id))
            .await
            .expect("account read")
            .is_none(),
        "admin_prot_store release: the attacker's wallet was credited"
    );
    assert_eq!(
        pair.harness
            .db
            .fetch_prot_store_purchase(&row.id)
            .await
            .expect("row read"),
        Some(row),
        "admin_prot_store release: the purchase moved"
    );
    assert!(
        pair.harness.play.calls().is_empty(),
        "admin_prot_store release: the store was asked"
    );
    pair.assert_unchanged("admin_prot_store_release", &before)
        .await;
    pair.assert_ticket_kept("admin_prot_store_release").await;
}

// ------------------------------------------------------------------------
// Take It Down staff actions
// ------------------------------------------------------------------------

/// Every Take It Down staff action that takes a ticket: its route file, its
/// path segment and a body. A refusal never reads the body.
const TAKEDOWN_ACTIONS: &[(&str, &str, &str)] = &[
    ("takedown_review.rs", "decline", r#"{"reason":"other"}"#),
    ("takedown_review.rs", "needs-info", ""),
    ("takedown_review.rs", "close", ""),
    ("takedown_holds.rs", "child-safety", ""),
    ("takedown_holds.rs", "unhide", r#"{"files":[]}"#),
    ("takedown_holds.rs", "restore", ""),
    ("takedown_remove.rs", "remove", r#"{"files":[]}"#),
];

/// `pair()`, with the victim a reviewer who passes every other gate:
/// privileged, on `[features.takedown] reviewers`, TOTP on. The config is
/// set before the harness is built, as `config()` is cached for 30 s from
/// the harness's first read, so the reviewer's id is chosen first. Once per
/// process: these tests need nextest, like `takedown_tests.rs`.
async fn takedown_pair() -> Pair {
    let reviewer = ulid::Ulid::new().to_string();
    let listed = reviewer.clone();
    revolt_config::overwrite_config(move |settings| {
        settings.features.takedown.enabled = true;
        settings.features.takedown.data_key =
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_string();
        settings.features.takedown.reviewers = vec![listed];
        settings.features.takedown.restore_enabled = true;
    })
    .await;

    let mut pair = pair_as(Some(reviewer)).await;
    pair.victim_user
        .update(
            &pair.harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("promote the victim");

    // Every other gate passes, so a refusal is the ticket's doing
    let settings = revolt_config::config().await;
    assert_eq!(
        settings.features.takedown.reviewers,
        vec![pair.victim_user.id.clone()],
        "setup: the victim is the listed reviewer"
    );
    let stored = pair
        .harness
        .db
        .fetch_user(&pair.victim_user.id)
        .await
        .expect("victim `User`");
    assert!(stored.privileged, "setup: the victim is privileged");
    assert!(
        pair.victim_account().await.mfa.is_active(),
        "setup: the victim's TOTP is on"
    );

    pair
}

/// A Take It Down action request on request `id`, with a reason and a body.
fn takedown_action<'c>(
    harness: &'c TestHarness,
    id: &str,
    action: &str,
    body: &str,
) -> LocalRequest<'c> {
    let request = harness
        .client
        .post(format!("/admin/takedown/requests/{}/{}", id, action))
        .header(ContentType::JSON)
        .header(Header::new("X-Audit-Log-Reason", "takedown review"));
    if body.is_empty() {
        request
    } else {
        request.body(body.to_string())
    }
}

/// The attacker's ticket on every action of one route file: each must be
/// refused by the guard, so the ticket survives every attempt. With the
/// binding gone the shared gate's own account check would still answer 403,
/// but only after the ticket was spent.
async fn foreign_ticket_takedown_file(file: &str) {
    let pair = takedown_pair().await;
    let before = victim_state(&pair).await;
    let id = ulid::Ulid::new().to_string();

    let actions: Vec<_> = TAKEDOWN_ACTIONS
        .iter()
        .filter(|(action_file, _, _)| *action_file == file)
        .collect();
    assert!(!actions.is_empty(), "{}: no actions listed", file);

    for (_, action, body) in actions {
        let route = format!("takedown {}", action);
        let status = pair
            .forged(takedown_action(&pair.harness, &id, action, body))
            .dispatch()
            .await
            .status();

        assert_eq!(status, Status::Forbidden, "{}", route);
        pair.assert_unchanged(&route, &before).await;
        pair.assert_ticket_kept(&route).await;
    }
}

#[test]
fn foreign_ticket_takedown_review() {
    rt().block_on(foreign_ticket_takedown_file("takedown_review.rs"))
}

#[test]
fn foreign_ticket_takedown_holds() {
    rt().block_on(foreign_ticket_takedown_file("takedown_holds.rs"))
}

#[test]
fn foreign_ticket_takedown_remove() {
    rt().block_on(foreign_ticket_takedown_file("takedown_remove.rs"))
}

#[test]
fn takedown_ticket_is_spent_by_one_action() {
    rt().block_on(takedown_ticket_is_spent_by_one_action_case())
}

/// `takedown_common.rs` holds the gate every action shares. The victim's own
/// ticket passes it once: the first action claims the ticket (this unknown
/// request then answers 404), and the same ticket is refused on every other
/// action, so one MFA check never authorizes a second action.
async fn takedown_ticket_is_spent_by_one_action_case() {
    let pair = takedown_pair().await;
    let id = ulid::Ulid::new().to_string();
    let own = saved_ticket(&pair.harness, &pair.victim.id, true).await;

    let response = with_ticket(
        takedown_action(&pair.harness, &id, "needs-info", ""),
        &pair.victim_session,
        &own,
    )
    .dispatch()
    .await;
    let status = response.status();
    let text = response.into_string().await.unwrap_or_default();
    assert_eq!(
        status,
        Status::NotFound,
        "the victim's own ticket passes the gate: {}",
        text
    );
    assert!(
        !ticket_exists(&pair.harness, &own).await,
        "the first action claims the ticket"
    );

    for (_, action, body) in TAKEDOWN_ACTIONS {
        let status = with_ticket(
            takedown_action(&pair.harness, &id, action, body),
            &pair.victim_session,
            &own,
        )
        .dispatch()
        .await
        .status();
        assert_eq!(
            status,
            Status::Unauthorized,
            "takedown {}: a spent ticket authorized it",
            action
        );
    }
}

// ------------------------------------------------------------------------
// Positive controls: the same setup, with the victim's own ticket
// ------------------------------------------------------------------------

#[test]
fn own_ticket_totp_disable_succeeds() {
    rt().block_on(own_ticket_totp_disable_succeeds_case())
}

async fn own_ticket_totp_disable_succeeds_case() {
    let pair = pair().await;
    let own = saved_ticket(&pair.harness, &pair.victim.id, true).await;

    let status = with_ticket(
        pair.harness.client.delete("/auth/mfa/totp"),
        &pair.victim_session,
        &own,
    )
    .dispatch()
    .await
    .status();

    assert_eq!(status, Status::NoContent);
    assert!(matches!(
        pair.victim_account().await.mfa.totp_token,
        Totp::Disabled
    ));
    assert!(
        !ticket_exists(&pair.harness, &own).await,
        "a validated ticket is consumed on use"
    );
}

#[test]
fn own_ticket_fetch_recovery_succeeds() {
    rt().block_on(own_ticket_fetch_recovery_succeeds_case())
}

async fn own_ticket_fetch_recovery_succeeds_case() {
    let pair = pair().await;
    let own = saved_ticket(&pair.harness, &pair.victim.id, true).await;

    let response = with_ticket(
        pair.harness.client.post("/auth/mfa/recovery"),
        &pair.victim_session,
        &own,
    )
    .dispatch()
    .await;

    assert_eq!(response.status(), Status::Ok);
    let codes: Vec<String> = response.into_json().await.expect("recovery codes");
    assert_eq!(codes, pair.victim.mfa.recovery_codes);
    assert!(
        !ticket_exists(&pair.harness, &own).await,
        "a validated ticket is consumed on use"
    );
}

// ========================================================================
// D. A passkey as the ticket factor
// ========================================================================

/// A real passkey for `account`, registered through the verifier from
/// `session`
async fn registered_passkey(
    harness: &TestHarness,
    account: &Account,
    session: &Session,
) -> SoftPasskey {
    let mut soft = SoftPasskey::new();
    let started = passkey::start_registration(&harness.db, account, &session.id)
        .await
        .expect("setup: registration options");
    let credential = soft.create(&started.options, PASSKEY_ORIGIN);
    passkey::finish_registration(
        &harness.db,
        account,
        &session.id,
        &started.challenge_id,
        credential,
        Some("Phone".to_string()),
    )
    .await
    .expect("setup: a registered passkey");
    soft
}

/// Start an assertion over HTTP from `session` and sign it with `soft`: the
/// body `PUT /auth/mfa/ticket` takes
async fn signed_assertion(
    harness: &TestHarness,
    session: &Session,
    soft: &SoftPasskey,
) -> serde_json::Value {
    let response = harness
        .client
        .post("/auth/passkey/assert/start")
        .header(Header::new("x-session-token", session.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "setup: assert/start");

    let started = response
        .into_json::<v0::ResponsePasskeyOptions>()
        .await
        .expect("`ResponsePasskeyOptions`");
    json!({
        "passkey_response": {
            "challenge_id": started.challenge_id,
            "credential": soft.get(&started.options, PASSKEY_ORIGIN),
        }
    })
}

async fn put_ticket(
    harness: &TestHarness,
    session: &Session,
    body: &serde_json::Value,
) -> (Status, String) {
    let response = harness
        .client
        .put("/auth/mfa/ticket")
        .header(Header::new("x-session-token", session.token.clone()))
        .body(body.to_string())
        .dispatch()
        .await;

    (
        response.status(),
        response.into_string().await.unwrap_or_default(),
    )
}

fn assert_no_ticket(status: Status, body: &str, what: &str) {
    assert_ne!(status, Status::Ok, "{what}: {body}");
    assert!(
        serde_json::from_str::<v0::MFATicket>(body).is_err(),
        "{what}: a ticket came back: {body}"
    );
}

fn minted_ticket(status: Status, body: &str, what: &str) -> v0::MFATicket {
    assert_eq!(status, Status::Ok, "{what}: {body}");
    let ticket = serde_json::from_str::<v0::MFATicket>(body).expect("`MFATicket`");
    assert!(ticket.validated, "{what}");
    ticket
}

/// `request` with a session token and a ticket as the API returned it
fn with_minted<'c>(
    request: LocalRequest<'c>,
    session: &Session,
    ticket: &v0::MFATicket,
) -> LocalRequest<'c> {
    request
        .header(Header::new("x-session-token", session.token.clone()))
        .header(Header::new("x-mfa-ticket", ticket.token.clone()))
}

/// The attacker's account, a session of its own, and a real passkey on it
async fn attacker_with_passkey(pair: &Pair) -> (Account, Session, SoftPasskey) {
    let db = &pair.harness.db;
    let attacker = db
        .fetch_account(&pair.attacker_ticket.account_id)
        .await
        .expect("attacker `Account`");
    let session = attacker
        .create_session(db, String::new())
        .await
        .expect("attacker's `Session`");
    let soft = registered_passkey(&pair.harness, &attacker, &session).await;
    (attacker, session, soft)
}

#[test]
fn foreign_passkey_mints_no_ticket_for_the_victim() {
    rt().block_on(foreign_passkey_mints_no_ticket_for_the_victim_case())
}

/// The attacker holds the victim's session token and a passkey of their
/// own. `PUT /auth/mfa/ticket` on the victim's session mints nothing from
/// it, whichever session the challenge was started on. The victim has a
/// passkey too, so a passkey is one of the victim's ticket methods and each
/// refusal is about whose passkey signed.
///
/// Fails if: `finish_assertion` stops checking that the challenge belongs
/// to the calling account (first half), or accepts a signature from a
/// credential that is not one of that account's (second half).
async fn foreign_passkey_mints_no_ticket_for_the_victim_case() {
    let pair = pair_with_passkeys().await;
    let harness = &pair.harness;

    let victim_passkey = registered_passkey(harness, &pair.victim, &pair.victim_session).await;
    let (attacker, attacker_session, mut attacker_passkey) = attacker_with_passkey(&pair).await;
    let before = victim_state(&pair).await;

    // A challenge the attacker started on their own session, signed by
    // their own passkey, sent from the victim's session
    let signed = signed_assertion(harness, &attacker_session, &attacker_passkey).await;
    let (status, body) = put_ticket(harness, &pair.victim_session, &signed).await;
    assert_no_ticket(status, &body, "the attacker's challenge");

    // A challenge started on the victim's session. Its options name the
    // victim's passkey; the attacker's authenticator signs anyway
    attacker_passkey.ignore_allow_list = true;
    let signed = signed_assertion(harness, &pair.victim_session, &attacker_passkey).await;
    let (status, body) = put_ticket(harness, &pair.victim_session, &signed).await;
    assert_no_ticket(status, &body, "the victim's challenge, the attacker's passkey");

    pair.assert_unchanged("passkey ticket", &before).await;

    // The control: the attacker's passkey does mint, for the attacker
    let signed = signed_assertion(harness, &attacker_session, &attacker_passkey).await;
    let (status, body) = put_ticket(harness, &attacker_session, &signed).await;
    assert_eq!(
        minted_ticket(status, &body, "the attacker's own session").account_id,
        attacker.id
    );

    // The control: and the victim's passkey mints for the victim
    let signed = signed_assertion(harness, &pair.victim_session, &victim_passkey).await;
    let (status, body) = put_ticket(harness, &pair.victim_session, &signed).await;
    assert_eq!(
        minted_ticket(status, &body, "the victim's own passkey").account_id,
        pair.victim.id
    );
}

#[test]
fn passkey_challenge_stays_with_its_session() {
    rt().block_on(passkey_challenge_stays_with_its_session_case())
}

/// A challenge started on one session of the victim cannot be finished on
/// another session of the same account, even with the right passkey.
///
/// Fails if: `finish_assertion` stops comparing the session that finishes
/// with the session that started the challenge.
async fn passkey_challenge_stays_with_its_session_case() {
    let pair = pair_with_passkeys().await;
    let harness = &pair.harness;
    let soft = registered_passkey(harness, &pair.victim, &pair.victim_session).await;
    let before = victim_state(&pair).await;

    let signed = signed_assertion(harness, &pair.victim_session, &soft).await;
    let (status, body) = put_ticket(harness, &pair.victim_other_session, &signed).await;
    assert_no_ticket(status, &body, "a challenge from another session");

    // Spent by that attempt: the session that started it cannot use it now
    let (status, body) = put_ticket(harness, &pair.victim_session, &signed).await;
    assert_no_ticket(status, &body, "a challenge that was already tried");

    pair.assert_unchanged("passkey ticket", &before).await;

    // The control: started and finished on one session, it mints
    let signed = signed_assertion(harness, &pair.victim_other_session, &soft).await;
    let (status, body) = put_ticket(harness, &pair.victim_other_session, &signed).await;
    assert_eq!(
        minted_ticket(status, &body, "one session").account_id,
        pair.victim.id
    );
}

#[test]
fn passkey_minted_ticket_is_bound_to_its_account() {
    rt().block_on(passkey_minted_ticket_is_bound_to_its_account_case())
}

/// A ticket minted with a passkey is an ordinary ticket: next to the
/// victim's session it is refused like the saved one in section A, and it
/// is not burned by the attempt.
///
/// Fails if: the passkey arm of `create_ticket` mints for any account but
/// the session's own, or `ValidatedTicket` stops binding the ticket.
async fn passkey_minted_ticket_is_bound_to_its_account_case() {
    let pair = pair_with_passkeys().await;
    let harness = &pair.harness;
    let (attacker, attacker_session, attacker_passkey) = attacker_with_passkey(&pair).await;

    let signed = signed_assertion(harness, &attacker_session, &attacker_passkey).await;
    let (status, body) = put_ticket(harness, &attacker_session, &signed).await;
    let ticket = minted_ticket(status, &body, "the attacker's own ticket");
    assert_eq!(ticket.account_id, attacker.id);

    let before = victim_state(&pair).await;

    let status = with_minted(
        harness.client.delete("/auth/mfa/totp"),
        &pair.victim_session,
        &ticket,
    )
    .dispatch()
    .await
    .status();
    assert_eq!(status, Status::Forbidden, "a passkey-minted foreign ticket");
    assert!(pair.victim_account().await.mfa.is_active());
    pair.assert_unchanged("passkey-minted ticket", &before).await;
    assert!(
        harness.db.fetch_ticket_by_token(&ticket.token).await.is_ok(),
        "the attacker's ticket was consumed by a request it could not authorize"
    );

    // The control: on the attacker's own session the same ticket is good
    let status = with_minted(
        harness.client.post("/auth/mfa/recovery"),
        &attacker_session,
        &ticket,
    )
    .dispatch()
    .await
    .status();
    assert_eq!(status, Status::Ok);
    assert!(
        harness.db.fetch_ticket_by_token(&ticket.token).await.is_err(),
        "a validated ticket is consumed on use"
    );
}

// ========================================================================
// B. Guard probe: the guards alone, on a bare Rocket
// ========================================================================

#[rocket::get("/validated")]
fn probe_validated(_ticket: ValidatedTicket) -> &'static str {
    "ok"
}

#[rocket::get("/optional")]
fn probe_optional(ticket: Option<ValidatedTicket>) -> &'static str {
    if ticket.is_some() {
        "some"
    } else {
        "none"
    }
}

#[rocket::get("/unvalidated")]
fn probe_unvalidated(_ticket: UnvalidatedTicket) -> &'static str {
    "ok"
}

async fn probe_client(harness: &TestHarness) -> Client {
    let rocket = rocket::build().manage(harness.db.clone()).mount(
        "/",
        rocket::routes![probe_validated, probe_optional, probe_unvalidated],
    );
    Client::tracked(rocket).await.expect("probe rocket")
}

/// GET `path` with `ticket`, an optional session, and optionally a bot token.
async fn probe(
    client: &Client,
    path: &str,
    session: Option<&Session>,
    ticket: &MFATicket,
    bot_token: bool,
) -> (Status, String) {
    let mut request = client
        .get(path.to_string())
        .header(Header::new("x-mfa-ticket", ticket.token.clone()));
    if let Some(session) = session {
        request = request.header(Header::new("x-session-token", session.token.clone()));
    }
    if bot_token {
        request = request.header(Header::new("x-bot-token", "anything"));
    }

    let response = request.dispatch().await;
    let status = response.status();
    (status, response.into_string().await.unwrap_or_default())
}

#[test]
fn guard_probe_refuses_a_foreign_session() {
    rt().block_on(guard_probe_refuses_a_foreign_session_case())
}

async fn guard_probe_refuses_a_foreign_session_case() {
    let harness = TestHarness::new().await;
    let (owner, owner_session, _) = harness.new_user().await;
    let (_, other_session, _) = harness.new_user().await;
    let ticket = saved_ticket(&harness, &owner.id, true).await;
    let client = probe_client(&harness).await;

    let (status, _) = probe(&client, "/validated", Some(&other_session), &ticket, false).await;
    assert_eq!(status, Status::Forbidden, "a ticket from another account");
    assert!(
        ticket_exists(&harness, &ticket).await,
        "a mismatch must not burn the ticket"
    );

    let (status, body) = probe(&client, "/validated", Some(&owner_session), &ticket, false).await;
    assert_eq!((status, body.as_str()), (Status::Ok, "ok"));
    assert!(
        !ticket_exists(&harness, &ticket).await,
        "a validated ticket is consumed on use"
    );
}

#[test]
fn guard_probe_needs_a_session() {
    rt().block_on(guard_probe_needs_a_session_case())
}

async fn guard_probe_needs_a_session_case() {
    let harness = TestHarness::new().await;
    let (owner, owner_session, _) = harness.new_user().await;
    let ticket = saved_ticket(&harness, &owner.id, true).await;
    let client = probe_client(&harness).await;

    // The session guard's own failure passes through
    let (status, _) = probe(&client, "/validated", None, &ticket, false).await;
    assert_eq!(status, Status::Unauthorized, "a ticket with no session");
    assert!(ticket_exists(&harness, &ticket).await);

    let (status, body) = probe(&client, "/validated", Some(&owner_session), &ticket, false).await;
    assert_eq!((status, body.as_str()), (Status::Ok, "ok"));
    assert!(!ticket_exists(&harness, &ticket).await);
}

#[test]
fn guard_probe_refuses_a_bot_token() {
    rt().block_on(guard_probe_refuses_a_bot_token_case())
}

/// The `User` guard prefers a bot token over the session, so a request that
/// carries one could act as the bot while the ticket matched the session.
async fn guard_probe_refuses_a_bot_token_case() {
    let harness = TestHarness::new().await;
    let (owner, owner_session, _) = harness.new_user().await;
    let ticket = saved_ticket(&harness, &owner.id, true).await;
    let client = probe_client(&harness).await;

    let (status, _) = probe(&client, "/validated", Some(&owner_session), &ticket, true).await;
    assert_eq!(status, Status::Forbidden, "a ticket next to a bot token");
    assert!(ticket_exists(&harness, &ticket).await);

    let (status, body) = probe(&client, "/validated", Some(&owner_session), &ticket, false).await;
    assert_eq!((status, body.as_str()), (Status::Ok, "ok"));
    assert!(!ticket_exists(&harness, &ticket).await);
}

#[test]
fn guard_probe_optional_is_none_for_a_foreign_ticket() {
    rt().block_on(guard_probe_optional_is_none_for_a_foreign_ticket_case())
}

async fn guard_probe_optional_is_none_for_a_foreign_ticket_case() {
    let harness = TestHarness::new().await;
    let (owner, owner_session, _) = harness.new_user().await;
    let (_, other_session, _) = harness.new_user().await;
    let ticket = saved_ticket(&harness, &owner.id, true).await;
    let client = probe_client(&harness).await;

    let (status, body) = probe(&client, "/optional", Some(&other_session), &ticket, false).await;
    assert_eq!((status, body.as_str()), (Status::Ok, "none"));
    assert!(ticket_exists(&harness, &ticket).await);

    let (status, body) = probe(&client, "/optional", Some(&owner_session), &ticket, false).await;
    assert_eq!((status, body.as_str()), (Status::Ok, "some"));
    assert!(!ticket_exists(&harness, &ticket).await);
}

#[test]
fn guard_probe_binds_an_unvalidated_ticket() {
    rt().block_on(guard_probe_binds_an_unvalidated_ticket_case())
}

async fn guard_probe_binds_an_unvalidated_ticket_case() {
    let harness = TestHarness::new().await;
    let (owner, owner_session, _) = harness.new_user().await;
    let (_, other_session, _) = harness.new_user().await;
    let ticket = saved_ticket(&harness, &owner.id, false).await;
    let client = probe_client(&harness).await;

    let (status, _) = probe(&client, "/unvalidated", None, &ticket, false).await;
    assert_eq!(
        status,
        Status::Unauthorized,
        "a login ticket with no session"
    );

    let (status, _) = probe(
        &client,
        "/unvalidated",
        Some(&other_session),
        &ticket,
        false,
    )
    .await;
    assert_eq!(
        status,
        Status::Forbidden,
        "a login ticket from another account"
    );

    let (status, body) = probe(
        &client,
        "/unvalidated",
        Some(&owner_session),
        &ticket,
        false,
    )
    .await;
    assert_eq!((status, body.as_str()), (Status::Ok, "ok"));
    // The unvalidated guard never consumes
    assert!(ticket_exists(&harness, &ticket).await);
}

// ========================================================================
// C. Textual contract: every ticket route has its test above
// ========================================================================

/// Test-only files: `tests.rs`, `test.rs`, `*_tests.rs`, and anything under
/// a `tests` directory. This file is one of them.
fn is_test_only(relative: &str) -> bool {
    let mut parts: Vec<&str> = relative.split('/').collect();
    let file = parts.pop().unwrap_or_default();
    file == "tests.rs"
        || file == "test.rs"
        || file.ends_with("_tests.rs")
        || parts.contains(&"tests")
}

/// The route files under `root`, relative and `/`-separated, whose code (not
/// their comments) names a ticket guard.
fn ticket_route_files(root: &Path) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("read {}: {}", dir.display(), error));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
                continue;
            }

            let relative = path
                .strip_prefix(root)
                .expect("under the routes directory")
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_only(&relative) {
                continue;
            }

            // Both names: `UnvalidatedTicket` does not contain `ValidatedTicket`
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
            if !source.contains("ValidatedTicket") && !source.contains("UnvalidatedTicket") {
                continue;
            }
            let code = without_comments(&source);
            if code.contains("ValidatedTicket") || code.contains("UnvalidatedTicket") {
                found.insert(relative);
            }
        }
    }

    found
}

#[test]
fn every_ticket_route_has_a_binding_test() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes"));
    let found = ticket_route_files(root);
    let listed: BTreeSet<String> = TICKET_ROUTES
        .iter()
        .map(|(file, _)| file.to_string())
        .collect();

    let unlisted: Vec<&String> = found.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "new ticket route: add a binding test, and its row in TICKET_ROUTES, for {:?}",
        unlisted
    );

    let stale: Vec<&String> = listed.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "{:?} no longer name a ticket guard: drop them from TICKET_ROUTES",
        stale
    );

    // Each row names a `#[test]` in this file
    let this_file = without_whitespace(&without_comments(include_str!("ticket_binding_tests.rs")));
    for (file, test) in TICKET_ROUTES {
        assert!(
            this_file.contains(&format!("#[test]fn{}()", test)),
            "{}: TICKET_ROUTES names `{}`, which is not a test in this file",
            file,
            test
        );
    }
}
