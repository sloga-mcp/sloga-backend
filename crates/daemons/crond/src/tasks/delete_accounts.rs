//! Sweep, every minute, that deletes the accounts whose scheduled deletion
//! is due.
//!
//! An account confirmed for deletion is purged within a minute. Its sessions
//! are deleted first (best-effort: the confirm route has already revoked them,
//! this covers a revoke that failed there and older scheduled rows), before
//! anything else runs for it.
//!
//! An account whose deletion fails at any step is not tried again for an
//! hour ([`RetryBackoff`]), so a failing Stripe cascade or a corrupt row is
//! not retried, and reported to Sentry, every minute.
//!
//! Each account goes through the payments cascade
//! (`revolt_payments::engine::on_account_deleted`) before `User::delete`
//! anonymises it: open orders are voided (a Paid one refunded), every order
//! is unlinked from the user and the Cipher membership is deleted.
//! `revolt-database` cannot call the payments crate (payments depends on it),
//! so the cascade is hooked here, at the only place an account is deleted.
//!
//! The Stripe half of the cascade (voiding and refunding open orders) is
//! best-effort: deleting an account must not wait on Stripe or on the
//! payments config, and what it leaves behind heals on its own (see
//! `on_account_deleted`): a Paid order that is not voided is voided and
//! refunded by the payments reconcile sweep, because fulfilment voids an
//! order whose buyer is unlinked or deleted.
//!
//! Unlinking the orders and deleting the membership must succeed
//! (`engine::unlink_account_payments`, run even without a payments config):
//! when either fails, the account is NOT deleted this run. It stays due, so
//! a later run (an hour on) tries the whole cascade again; once the account is
//! marked deleted nothing would ever unlink its orders. Any other failed
//! step of one account (reading its user, `User::delete`, marking it
//! deleted) is handled the same way, so it never stops the rest of the run.
//!
//! The Prot wallet is forfeited after `User::delete`
//! (`engine::prot::forfeit_wallet_on_deletion`, whatever the Prot flags
//! say): the delete cascade (the owner's servers among it) runs first, so
//! anything it pays back into the wallet is forfeited with the rest, and the
//! user is already flagged deleted, so a credit that lands after the forfeit
//! is forfeited by the engine's second pass (`forfeit:{user_id}:{n}`). The
//! forfeit must succeed too: when it fails the account is not marked deleted
//! and stays due, and the next run repeats the cascade and the forfeit.
//!
//! The user's held pledges are forfeited between the two
//! (`engine::prot::forfeit_held_pledges_on_deletion`, S5b 9.6): after the
//! cascade, which cancels the goals of the owner's own servers and so
//! returns those pledges to the wallet, and before the wallet forfeit, which
//! takes them with the rest. A failure there is handled like a failed
//! wallet forfeit.
//!
//! The Stripe secret key is only handed to the client; it is never logged.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::{Duration, Instant};

use revolt_database::{Account, Database};
use revolt_payments::{
    engine,
    settings::PaymentsSettings,
    stripe::{ReqwestStripe, StripeApi},
};
use revolt_result::Result;
use tokio::time::sleep;

/// The payments config and Stripe client the cascade runs with; None skips
/// the cascade
type Payments<'a> = Option<(&'a PaymentsSettings, &'a dyn StripeApi)>;

/// How often the sweep runs: a confirmed deletion is purged within this
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// How long an account whose deletion failed waits before it is tried again
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

pub async fn task(db: Database, _: revolt_database::AMQP) -> Result<()> {
    // Owned by this loop: a restart of the task (the wrapper in `main.rs`
    // restarts it after an error) or of crond starts it empty, so a failing
    // account can then be tried once before its hour is up
    let mut backoff = RetryBackoff::default();

    loop {
        let due = db.fetch_accounts_due_for_deletion().await?;
        let accounts = backoff.ready(due, Instant::now());
        let count = accounts.len();

        if !accounts.is_empty() {
            let payments = payments_settings().await.map(|s| {
                let stripe = ReqwestStripe::new(s.secret_key.clone());
                (s, stripe)
            });
            let payments = payments
                .as_ref()
                .map(|(s, stripe)| (s, stripe as &dyn StripeApi));

            let swept = delete_accounts(&db, payments, accounts).await?;
            backoff.record(&swept, Instant::now());

            // Only when something was due: this runs every minute
            log::info!(
                "Deleted {} of {count} accounts due for deletion ({} waiting to be retried).",
                swept.deleted.len(),
                backoff.waiting()
            );
        }

        sleep(SWEEP_EVERY).await
    }
}

/// The outcome of one run over the accounts it was given: the ids deleted
/// and the ids skipped (any step failed; still due)
#[derive(Debug, Default, PartialEq, Eq)]
struct Swept {
    deleted: Vec<String>,
    failed: Vec<String>,
}

/// When each account whose deletion failed may be tried again
///
/// In memory, owned by the task loop. An account whose deletion failed or
/// was skipped is not tried again until [`RETRY_AFTER`] after that run
/// ended; one deleted is forgotten, and so is one no longer due (cancelled
/// or deleted by other means).
#[derive(Debug, Default)]
struct RetryBackoff {
    next_attempt: HashMap<String, Instant>,
}

impl RetryBackoff {
    /// The accounts of `due` to try at `now`: those without a pending
    /// retry time, or whose retry time has come. Forgets every account
    /// that is no longer due.
    fn ready(&mut self, due: Vec<Account>, now: Instant) -> Vec<Account> {
        let due_ids: HashSet<&str> = due.iter().map(|account| account.id.as_str()).collect();
        self.next_attempt
            .retain(|id, _| due_ids.contains(id.as_str()));

        due.into_iter()
            .filter(|account| {
                self.next_attempt
                    .get(&account.id)
                    .is_none_or(|next| *next <= now)
            })
            .collect()
    }

    /// Record a run that ended at `now`: the deleted accounts are
    /// forgotten, the failed ones wait [`RETRY_AFTER`] from `now`
    fn record(&mut self, swept: &Swept, now: Instant) {
        for id in &swept.deleted {
            self.next_attempt.remove(id);
        }
        for id in &swept.failed {
            self.next_attempt.insert(id.clone(), now + RETRY_AFTER);
        }
    }

    /// How many accounts have a retry time recorded
    fn waiting(&self) -> usize {
        self.next_attempt.len()
    }
}

/// The payments config for the cascade
///
/// The cascade runs whether or not payments are enabled: unlinking orders
/// and deleting the membership is data hygiene, and a Paid order is refunded
/// either way. When the config does not validate (only the sale fields can
/// fail: the cap or the close date), the cascade still runs, with the sale
/// fields at their defaults and the configured `[api.stripe]`; no sale field
/// bears on voiding, refunding or unlinking. None only if even that fails.
async fn payments_settings() -> Option<PaymentsSettings> {
    match PaymentsSettings::load().await {
        Ok(settings) => Some(settings),
        Err(err) => {
            // `PaymentsSettings::from_parts` has already logged which field
            // is wrong; the error itself carries no config values
            log::error!(
                "Account deletion: the payments config is invalid ({err:?}); running the \
                 payments cascade with the sale settings at their defaults"
            );
            let config = revolt_config::config().await;
            match PaymentsSettings::for_settlement(&config.api.stripe) {
                Ok(settings) => Some(settings),
                Err(err) => {
                    log::error!(
                        "Account deletion: no usable payments config ({err:?}); the payments \
                         cascade is skipped"
                    );
                    None
                }
            }
        }
    }
}

/// Delete `accounts`: their sessions first, then the payments cascade, then
/// the user, then the account. Which were deleted and which were skipped
/// (see [`delete_accounts_with`])
async fn delete_accounts(
    db: &Database,
    payments: Payments<'_>,
    accounts: Vec<Account>,
) -> Result<Swept> {
    delete_accounts_with(db, accounts, |user_id| async move {
        payments_cascade(db, payments, &user_id).await
    })
    .await
}

/// [`delete_accounts`] with the payments cascade passed in (tests inject a
/// failing one). Which accounts were deleted and which were skipped.
///
/// Each account is isolated: when any of its steps fails (reading the user,
/// the cascade, `User::delete`, marking the account deleted), the failure is
/// logged and reported with the account id only, the account is skipped, not
/// marked deleted, and stays due, so a later run (an hour on) tries it again
/// from the start; the accounts after it still go ahead. One account that
/// cannot be deleted (for example one whose protected-channel seat release
/// fails on an undecodable seat row, design 6.3) must not hold up every
/// deletion queued behind it. Every step is safe to run again on that retry.
///
/// The held Prot pledges and then the Prot wallet are forfeited after
/// `User::delete` and before the account is marked deleted; when either
/// forfeit fails the account is skipped the same way (that run has already
/// anonymised the user).
///
/// The account's sessions are deleted before any of that (see
/// [`delete_account`]); the task loop holds a skipped account back for
/// [`RETRY_AFTER`] before the next try.
async fn delete_accounts_with<F, Fut>(
    db: &Database,
    accounts: Vec<Account>,
    cascade: F,
) -> Result<Swept>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut swept = Swept::default();

    for account in accounts {
        let id = account.id.clone();
        if delete_account(db, account, &cascade).await {
            swept.deleted.push(id);
        } else {
            swept.failed.push(id);
        }
    }

    Ok(swept)
}

/// Delete one account (see [`delete_accounts_with`]). True if it was
/// deleted; false if a step failed, which has been logged and reported.
async fn delete_account<F, Fut>(db: &Database, mut account: Account, cascade: &F) -> bool
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    // First, once per try, before `User::delete` (which leaves sessions in
    // place) and before any step that can fail: the account is gone for
    // good, so its sessions die even when the rest of its deletion has to
    // wait for a retry. Best-effort: a failure is logged and the deletion
    // goes ahead (the confirm route has already revoked them once).
    if let Err(err) = account.delete_all_sessions(db, None).await {
        log::error!(
            "Account deletion of {}: its sessions could not be deleted; deleting the account \
             anyway: {err:?}",
            account.id
        );
    }

    let mut user = match db.fetch_user(&account.id).await {
        Ok(user) => user,
        Err(err) => {
            skip_account(&account.id, "its user could not be read", &err);
            return false;
        }
    };

    // Before `User::delete`: the open orders are still linked to the
    // user, so they can be found, voided and refunded
    if let Err(err) = cascade(user.id.clone()).await {
        log::error!(
            "Account deletion of {}: its payment orders could not be unlinked or its \
             membership deleted; not deleting the account this run, retrying in an hour: \
             {err:?}",
            user.id
        );
        report_skip(
            &account.id,
            "its payment orders could not be unlinked or its membership deleted",
            &err,
        );
        return false;
    }

    // A failure part way through can leave the user partly deleted (its
    // bots and owned servers gone, say); the retry runs it again
    if let Err(err) = user.delete(db).await {
        skip_account(&account.id, "deleting its user failed", &err);
        return false;
    }

    // Prot (D11, S5b 9.6): the held pledges leave their holds AFTER the delete cascade (the
    // goals of the owner's own servers were cancelled there, which returned those pledges to
    // the wallet) and before the wallet forfeit below, which takes what came back. Same
    // failure rule as the wallet forfeit.
    let now = revolt_database::now_ms();
    if let Err(err) = engine::prot::forfeit_held_pledges_on_deletion(db, &user.id, now).await {
        skip_account(
            &account.id,
            "its held Prot pledges could not be forfeited",
            &err,
        );
        return false;
    }

    // Prot (D11): the wallet is forfeited AFTER the delete cascade (S5b: settlements and
    // goal cancellations pay the owner's own share into the wallet first). Must succeed: on
    // failure the account stays due and the next run repeats the cascade (as a failed
    // mark_deleted does).
    if let Err(err) =
        engine::prot::forfeit_wallet_on_deletion(db, &user.id, revolt_database::now_ms()).await
    {
        skip_account(&account.id, "its Prot wallet could not be forfeited", &err);
        return false;
    }

    if let Err(err) = account.mark_deleted(db).await {
        skip_account(
            &account.id,
            "its user was deleted but the account could not be marked deleted",
            &err,
        );
        return false;
    }

    true
}

/// Log and report (account id only, never account content) that the
/// deletion of `account_id` failed at `step` and is retried in an hour
fn skip_account(account_id: &str, step: &str, err: &revolt_result::Error) {
    log::error!(
        "Account deletion of {account_id}: {step}; not marking the account deleted this run, \
         retrying in an hour: {err:?}"
    );
    report_skip(account_id, step, err);
}

/// Report to Sentry that the deletion of `account_id` was skipped at
/// `step`. The event carries the account id (audit C11: the error alone
/// does not say which account to look at) and the error, and nothing else
/// of the account. crond has no Sentry scope API of its own, so the id goes
/// in the message; with the retry backoff, one account that keeps failing
/// reports about once an hour, not every minute.
fn report_skip(account_id: &str, step: &str, err: &revolt_result::Error) {
    revolt_config::capture_message(
        &skip_report(account_id, step, err),
        revolt_config::Level::Error,
    );
}

/// The Sentry message of [`report_skip`]
fn skip_report(account_id: &str, step: &str, err: &revolt_result::Error) -> String {
    format!("Account deletion of {account_id} skipped, retried in an hour: {step}: {err:?}")
}

/// The payments cascade for `user_id`. The voids are best-effort (logged by
/// the engine); Err only when unlinking the orders or deleting the
/// membership failed, which must stop the deletion. Without a usable
/// payments config only that unlink part runs.
async fn payments_cascade(db: &Database, payments: Payments<'_>, user_id: &str) -> Result<()> {
    let Some((settings, stripe)) = payments else {
        log::error!(
            "Account deletion of {user_id}: no usable payments config, so its open orders are \
             not voided now (the reconcile sweep refunds a Paid one); unlinking them"
        );
        return engine::unlink_account_payments(db, user_id).await;
    };

    let now_ms = revolt_database::now_ms();
    engine::on_account_deleted(db, stripe, settings, user_id, now_ms).await
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::Timestamp;
    use revolt_config::{ApiStripe, FeaturePayments};
    use revolt_database::test_teardown::TestDatabaseGuard;
    use revolt_database::{
        DatabaseInfo, DeletionInfo, EmailVerification, OrderState, PaymentOrder, Session, User,
        VoidReason,
    };
    use revolt_models::v0::{CipherReturnTo, CipherTier, UserFlags};
    use revolt_payments::{
        catalog::CIPHER_CAP_MAX,
        dispatch,
        engine::{FulfilOutcome, LEASE_MS},
        stripe::{CheckoutSession, MockStripe, StripeError},
    };
    use revolt_result::create_error;

    use revolt_database::{
        prot_key_admin, prot_key_forfeit, prot_key_purchase, prot_user_account, ProtAmount,
        ProtPosting, ProtRef, Server, PROT_ACTOR_DELETION, PROT_ACTOR_PAYMENTS, PROT_SYS_ADJUST,
        PROT_SYS_FORFEITED, PROT_SYS_ISSUED,
    };
    use revolt_models::v0::{DataCreateServer, ProtEntryKind};

    use revolt_database::{
        prot_hold_account, prot_key_forfeit_hold, prot_key_pledge_return, ProtGoal, ProtPledge,
        ProtPledgeInput, ProtTankRules,
    };
    use revolt_models::v0::{ProtGoalKind, ProtGoalState, ProtPlan, ProtPledgeState};

    use super::*;

    async fn reference_db() -> Database {
        let db = DatabaseInfo::Reference.connect().await.expect("database");
        db.seed_cipher_numbers(CIPHER_CAP_MAX).await.unwrap();
        db
    }

    fn settings() -> PaymentsSettings {
        let payments = FeaturePayments {
            enabled: true,
            cipher_sales_open: true,
            ..FeaturePayments::default()
        };
        PaymentsSettings::from_parts(&payments, &ApiStripe::default()).unwrap()
    }

    #[allow(clippy::disallowed_methods)]
    async fn insert_user(db: &Database, id: &str) {
        db.insert_user(&User {
            id: id.to_string(),
            username: id.to_string(),
            discriminator: "0001".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    }

    /// A disabled account `id` with no deletion state
    fn disabled_account(id: &str) -> Account {
        Account {
            id: id.to_string(),
            email: format!("{id}@example.com"),
            email_normalised: format!("{id}@example.com"),
            password: String::new(),
            disabled: true,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        }
    }

    /// An account whose deletion is due now. `save_account` never writes
    /// `deletion`, so the schedule goes through its own op after the save.
    async fn schedule_deletion(db: &Database, id: &str) {
        db.save_account(&disabled_account(id)).await.unwrap();
        db.set_account_deletion(
            id,
            Some(DeletionInfo::Scheduled {
                after: Timestamp::now_utc(),
            }),
        )
        .await
        .unwrap();
        assert!(
            matches!(
                db.fetch_account(id).await.unwrap().deletion,
                Some(DeletionInfo::Scheduled { .. })
            ),
            "{id} is scheduled for deletion"
        );
    }

    /// The outcome of a run that deleted `deleted` and skipped `failed`
    fn swept(deleted: &[&str], failed: &[&str]) -> Swept {
        Swept {
            deleted: deleted.iter().map(|id| id.to_string()).collect(),
            failed: failed.iter().map(|id| id.to_string()).collect(),
        }
    }

    /// The sweep body over the accounts that are due, with `stripe`
    async fn sweep(db: &Database, stripe: &MockStripe, s: &PaymentsSettings) {
        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 1, "one account is due for deletion");
        delete_accounts(db, Some((s, stripe as &dyn StripeApi)), accounts)
            .await
            .unwrap();
    }

    /// Start a checkout; the Pending order it created
    async fn checkout(
        db: &Database,
        stripe: &MockStripe,
        s: &PaymentsSettings,
        user: &str,
        tier: CipherTier,
    ) -> PaymentOrder {
        let url = engine::create_cipher_checkout(
            db,
            stripe,
            s,
            user,
            tier,
            CipherReturnTo::Web,
            revolt_database::now_ms(),
        )
        .await
        .unwrap();
        db.fetch_payment_orders_by_user(user, &[OrderState::Pending])
            .await
            .unwrap()
            .into_iter()
            .find(|o| o.checkout_url.as_deref() == Some(url.as_str()))
            .expect("the checkout's Pending order")
    }

    /// The buyer pays the order's session with `payment_intent`
    fn pay(stripe: &MockStripe, order: &PaymentOrder, payment_intent: &str) -> CheckoutSession {
        let id = order.checkout_session_id.clone().expect("session id");
        let mut session = stripe.session(&id).expect("session at Stripe");
        session.status = Some("complete".to_string());
        session.payment_status = Some("paid".to_string());
        session.payment_intent = Some(payment_intent.to_string());
        stripe.set_session(session.clone());
        session
    }

    async fn order(db: &Database, id: &str) -> PaymentOrder {
        db.fetch_payment_order(id).await.unwrap().unwrap()
    }

    /// Checkout, pay and fulfil; the Fulfilled order
    async fn buy(
        db: &Database,
        stripe: &MockStripe,
        s: &PaymentsSettings,
        user: &str,
        payment_intent: &str,
    ) -> PaymentOrder {
        let pending = checkout(db, stripe, s, user, CipherTier::T99).await;
        let session = pay(stripe, &pending, payment_intent);
        let now = revolt_database::now_ms();
        assert_eq!(
            engine::fulfil_order(db, stripe, s, &pending.id, &session, now)
                .await
                .unwrap(),
            FulfilOutcome::Fulfilled
        );
        let fulfilled = order(db, &pending.id).await;
        assert_eq!(fulfilled.state, OrderState::Fulfilled);
        fulfilled
    }

    /// Checkout and pay; a fulfilment recorded the payment and died before
    /// applying it (its lease released). The Paid order.
    async fn stranded_paid(
        db: &Database,
        stripe: &MockStripe,
        s: &PaymentsSettings,
        user: &str,
        payment_intent: &str,
    ) -> PaymentOrder {
        let pending = checkout(db, stripe, s, user, CipherTier::T99).await;
        pay(stripe, &pending, payment_intent);

        let now = revolt_database::now_ms();
        let until = now + LEASE_MS;
        let mut leased = db
            .acquire_payment_order_lease(&pending.id, now, until)
            .await
            .unwrap()
            .expect("lease");
        leased.state = OrderState::Paid;
        leased.payment_intent_id = Some(payment_intent.to_string());
        assert!(db
            .update_payment_order_if_state(&leased, OrderState::Pending)
            .await
            .unwrap());
        db.release_payment_order_lease(&pending.id, until)
            .await
            .unwrap();

        let stored = order(db, &pending.id).await;
        assert_eq!(stored.state, OrderState::Paid);
        assert_eq!(stored.lease_until, None);
        stored
    }

    /// `(payment intent, idempotency key)` of every refund call
    fn refund_calls(stripe: &MockStripe) -> Vec<(String, Option<String>)> {
        stripe
            .calls()
            .into_iter()
            .filter(|(method, _, _)| method == "create_refund")
            .map(|(_, payment_intent, key)| (payment_intent, key))
            .collect()
    }

    /// The user is anonymised (no public badge) and the account is marked
    /// deleted
    async fn assert_deleted(db: &Database, id: &str) {
        let user = db.fetch_user(id).await.unwrap();
        assert_ne!(
            user.flags.unwrap_or_default() & UserFlags::Deleted as i32,
            0,
            "the user is flagged deleted"
        );
        assert_eq!(user.cipher, None, "a deleted account has no public badge");

        let account = db.fetch_account(id).await.unwrap();
        assert_eq!(account.deletion, Some(DeletionInfo::Deleted));
    }

    #[tokio::test]
    async fn a_member_loses_the_membership_and_their_orders_are_unlinked() {
        let db = reference_db().await;
        let stripe = MockStripe::new();
        let s = settings();
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;

        let first = buy(&db, &stripe, &s, "u1", "pi_1").await;
        let other = buy(&db, &stripe, &s, "u2", "pi_2").await;
        assert!(db.fetch_user("u1").await.unwrap().cipher.is_some());
        schedule_deletion(&db, "u1").await;

        sweep(&db, &stripe, &s).await;

        assert_deleted(&db, "u1").await;
        assert!(db.fetch_cipher_membership("u1").await.unwrap().is_none());

        // The payment record stays, unlinked and not refunded
        let kept = order(&db, &first.id).await;
        assert_eq!(kept.state, OrderState::Fulfilled);
        assert_eq!(kept.user_id, None);
        assert!(refund_calls(&stripe).is_empty());

        // Only the deleted account's rows are touched
        let other_member = db
            .fetch_cipher_membership("u2")
            .await
            .unwrap()
            .expect("u2 keeps the membership");
        assert_eq!(other_member.orders, vec![other.id.clone()]);
        assert_eq!(order(&db, &other.id).await.user_id.as_deref(), Some("u2"));
        assert!(db.fetch_user("u2").await.unwrap().cipher.is_some());
    }

    #[tokio::test]
    async fn a_paid_order_is_voided_and_refunded_under_the_void_key() {
        let db = reference_db().await;
        let stripe = MockStripe::new();
        let s = settings();
        insert_user(&db, "u1").await;

        let paid = stranded_paid(&db, &stripe, &s, "u1", "pi_paid").await;
        let open = checkout(&db, &stripe, &s, "u1", CipherTier::T149).await;
        schedule_deletion(&db, "u1").await;

        sweep(&db, &stripe, &s).await;

        assert_deleted(&db, "u1").await;

        let voided = order(&db, &paid.id).await;
        assert_eq!(voided.state, OrderState::Voided);
        assert_eq!(voided.void_reason, Some(VoidReason::AccountDeleted));
        assert_eq!(voided.user_id, None);
        assert_eq!(
            refund_calls(&stripe),
            vec![("pi_paid".to_string(), Some(format!("void-{}", paid.id)))]
        );
        assert_eq!(stripe.refund_count_for("pi_paid"), 1);

        // The open checkout is voided too, and not refunded (nothing was paid)
        let closed = order(&db, &open.id).await;
        assert_eq!(closed.state, OrderState::Voided);
        assert_eq!(closed.void_reason, Some(VoidReason::AccountDeleted));
        assert_eq!(closed.user_id, None);
        assert!(db.fetch_cipher_membership("u1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_failed_refund_does_not_block_the_deletion_and_reconcile_refunds_later() {
        let db = reference_db().await;
        let stripe = MockStripe::new();
        let s = settings();
        insert_user(&db, "u1").await;

        let paid = stranded_paid(&db, &stripe, &s, "u1", "pi_paid").await;
        schedule_deletion(&db, "u1").await;

        // Stripe is down during the deletion
        stripe.fail_next(
            "create_refund",
            StripeError::Transport("connection refused".to_string()),
        );
        sweep(&db, &stripe, &s).await;

        assert_deleted(&db, "u1").await;
        let stranded = order(&db, &paid.id).await;
        assert_eq!(stranded.state, OrderState::Paid, "the void did not happen");
        assert_eq!(stranded.user_id, None, "but the order is unlinked");
        assert_eq!(stripe.refund_count_for("pi_paid"), 0);

        // The reconcile sweep picks the unlinked Paid order up and refunds it
        dispatch::reconcile(&db, &stripe, &s, revolt_database::now_ms() + 1)
            .await
            .unwrap();

        let voided = order(&db, &paid.id).await;
        assert_eq!(voided.state, OrderState::Voided);
        assert_eq!(voided.void_reason, Some(VoidReason::AccountDeleted));
        assert_eq!(stripe.refund_count_for("pi_paid"), 1);
        assert_eq!(
            refund_calls(&stripe).last(),
            Some(&("pi_paid".to_string(), Some(format!("void-{}", paid.id))))
        );
    }

    #[tokio::test]
    async fn the_deletion_goes_ahead_without_a_payments_config() {
        let db = reference_db().await;
        let stripe = MockStripe::new();
        let s = settings();
        insert_user(&db, "u1").await;
        let member = buy(&db, &stripe, &s, "u1", "pi_member").await;
        schedule_deletion(&db, "u1").await;

        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 1);
        delete_accounts(&db, None, accounts).await.unwrap();

        assert_deleted(&db, "u1").await;
        // The unlink half still ran: no Stripe call is needed for it
        assert!(db.fetch_cipher_membership("u1").await.unwrap().is_none());
        assert_eq!(order(&db, &member.id).await.user_id, None);
    }

    /// A failed unlink (or membership delete) stops the deletion of that
    /// account only: it is not anonymised or marked deleted, stays due,
    /// and the next run deletes it
    #[tokio::test]
    async fn a_failed_unlink_keeps_the_account_for_the_next_run() {
        let db = reference_db().await;
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;
        schedule_deletion(&db, "u1").await;
        schedule_deletion(&db, "u2").await;

        // The database refuses u1's unlink this run
        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 2);
        delete_accounts_with(&db, accounts, |user_id| async move {
            if user_id == "u1" {
                Err(create_error!(InternalError))
            } else {
                Ok(())
            }
        })
        .await
        .unwrap();

        // u2 went ahead; u1 did not
        assert_deleted(&db, "u2").await;
        let kept = db.fetch_user("u1").await.unwrap();
        assert_eq!(
            kept.flags.unwrap_or_default() & UserFlags::Deleted as i32,
            0,
            "u1 is not anonymised"
        );
        assert!(matches!(
            db.fetch_account("u1").await.unwrap().deletion,
            Some(DeletionInfo::Scheduled { .. })
        ));
        let due = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(
            due.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            ["u1"],
            "u1 is still due"
        );

        // Next run: the cascade succeeds and the account is deleted
        delete_accounts_with(&db, due, |_| async { Ok(()) })
            .await
            .unwrap();
        assert_deleted(&db, "u1").await;
    }

    /// A fresh database on the driver `TEST_DB` names (it must be set:
    /// `DatabaseInfo::Test` panics without it rather than reach the
    /// configured database), in the harness name shape the guard drops when
    /// the test ends, panics included
    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    /// The accounts due for deletion, in the order of `ids` (the failing
    /// account first, so a run that stops at it never reaches the others)
    async fn due_in_order(db: &Database, ids: &[&str]) -> Vec<Account> {
        let mut due = db.fetch_accounts_due_for_deletion().await.unwrap();
        due.sort_by_key(|account| ids.iter().position(|id| *id == account.id));
        assert_eq!(
            due.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            ids,
            "the accounts due for deletion"
        );
        due
    }

    /// The account `id` was not marked deleted and is still due
    async fn assert_still_due(db: &Database, id: &str) {
        assert!(
            matches!(
                db.fetch_account(id).await.unwrap().deletion,
                Some(DeletionInfo::Scheduled { .. })
            ),
            "{id} is still scheduled for deletion"
        );
        let due = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert!(due.iter().any(|a| a.id == id), "{id} is still due");
    }

    async fn assert_not_anonymised(db: &Database, id: &str) {
        let user = db.fetch_user(id).await.unwrap();
        assert_eq!(
            user.flags.unwrap_or_default() & UserFlags::Deleted as i32,
            0,
            "{id} is not anonymised"
        );
    }

    /// An account whose user cannot be read (here it has none) is skipped
    /// and stays due; the account after it is still deleted, and the next
    /// run deletes the skipped one once its user can be read. Both drivers.
    #[tokio::test]
    async fn an_unreadable_user_does_not_block_the_next_account() {
        let (db, _guard) = test_db().await;
        schedule_deletion(&db, "u1").await;
        insert_user(&db, "u2").await;
        schedule_deletion(&db, "u2").await;

        let due = due_in_order(&db, &["u1", "u2"]).await;
        let deleted = delete_accounts_with(&db, due, |_| async { Ok(()) }).await;

        assert_deleted(&db, "u2").await;
        assert_eq!(
            deleted.unwrap(),
            swept(&["u2"], &["u1"]),
            "only u2 was deleted"
        );
        assert_still_due(&db, "u1").await;

        insert_user(&db, "u1").await;
        let due = due_in_order(&db, &["u1"]).await;
        let deleted = delete_accounts_with(&db, due, |_| async { Ok(()) }).await;
        assert_eq!(deleted.unwrap(), swept(&["u1"], &[]));
        assert_deleted(&db, "u1").await;
    }

    /// `User::delete` fails for one account: an undecodable `channel_seats`
    /// row of that user makes its protected-channel seat release fail
    /// (design 6.3). That account is skipped, not anonymised, and stays due;
    /// the account after it is still deleted. The next run retries it (and
    /// fails again while the row is corrupt); once the row is repaired, the
    /// next run deletes it. Mongo only: the Reference driver cannot hold an
    /// undecodable row, so there the test returns early.
    #[tokio::test]
    async fn a_failed_seat_release_does_not_block_the_next_account() {
        use revolt_database::mongodb::bson::{doc, Document};
        use revolt_result::ErrorType;

        let (db, _guard) = test_db().await;
        let Database::MongoDb(mongo) = &db else {
            eprintln!(
                "NOTE a_failed_seat_release_does_not_block_the_next_account: Mongo only, \
                 skipped under TEST_DB=REFERENCE"
            );
            return;
        };
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;
        schedule_deletion(&db, "u1").await;
        schedule_deletion(&db, "u2").await;

        // An Int32 `channel_id` cannot decode into `ChannelSeat`, and the
        // row matches the unscoped release's `{user_id, released_at: null}`
        let seats = mongo.col::<Document>("channel_seats");
        seats
            .insert_one(doc! {
                "_id": "corrupt",
                "channel_id": 5_i32,
                "user_id": "u1",
                "seated_at": 0_i64,
            })
            .await
            .expect("insert the undecodable seat row");
        let err = db
            .release_channel_seats_for_user("u1", None, Timestamp::now_utc())
            .await
            .expect_err("u1's seat release fails");
        assert!(
            matches!(
                &err.error_type,
                ErrorType::DatabaseError { collection, .. } if collection == "channel_seats"
            ),
            "{err:?}"
        );

        let due = due_in_order(&db, &["u1", "u2"]).await;
        let deleted = delete_accounts_with(&db, due, |_| async { Ok(()) }).await;

        assert_deleted(&db, "u2").await;
        assert_eq!(
            deleted.unwrap(),
            swept(&["u2"], &["u1"]),
            "only u2 was deleted"
        );
        assert_not_anonymised(&db, "u1").await;
        assert_still_due(&db, "u1").await;

        // Retried next run; the row is still corrupt, so it is kept again
        let due = due_in_order(&db, &["u1"]).await;
        let deleted = delete_accounts_with(&db, due, |_| async { Ok(()) }).await;
        assert_eq!(deleted.unwrap(), swept(&[], &["u1"]));
        assert_not_anonymised(&db, "u1").await;
        assert_still_due(&db, "u1").await;

        // The operator repair (design 6.3): delete the corrupt row
        seats
            .delete_one(doc! { "_id": "corrupt" })
            .await
            .expect("delete the corrupt seat row");
        let due = due_in_order(&db, &["u1"]).await;
        let deleted = delete_accounts_with(&db, due, |_| async { Ok(()) }).await;
        assert_eq!(deleted.unwrap(), swept(&["u1"], &[]));
        assert_deleted(&db, "u1").await;
    }

    /// Marking one account deleted fails after its user was deleted
    /// (injected: a unique `email_normalised` index, as production has, and
    /// another account already holding the `Deleted User <id>` address
    /// `Account::mark_deleted` writes). That account stays due and the
    /// account after it is still deleted; the next run runs the whole
    /// deletion again, `User::delete` included, and marks it deleted. Mongo
    /// only: a Reference save never fails, so there the test returns early.
    #[tokio::test]
    async fn a_failed_mark_deleted_does_not_block_the_next_account() {
        use revolt_database::mongodb::{
            bson::{doc, Document},
            options::IndexOptions,
            IndexModel,
        };

        let (db, _guard) = test_db().await;
        let Database::MongoDb(mongo) = &db else {
            eprintln!(
                "NOTE a_failed_mark_deleted_does_not_block_the_next_account: Mongo only, \
                 skipped under TEST_DB=REFERENCE"
            );
            return;
        };
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;
        schedule_deletion(&db, "u1").await;
        schedule_deletion(&db, "u2").await;

        let accounts = mongo.col::<Document>("accounts");
        accounts
            .create_index(
                IndexModel::builder()
                    .keys(doc! { "email_normalised": 1 })
                    .options(IndexOptions::builder().unique(true).build())
                    .build(),
            )
            .await
            .expect("unique email_normalised index");
        accounts
            .insert_one(doc! { "_id": "decoy", "email_normalised": "Deleted User u1" })
            .await
            .expect("insert the decoy account");

        let due = due_in_order(&db, &["u1", "u2"]).await;
        let deleted = delete_accounts_with(&db, due, |_| async { Ok(()) }).await;

        assert_deleted(&db, "u2").await;
        assert_eq!(
            deleted.unwrap(),
            swept(&["u2"], &["u1"]),
            "only u2 was deleted"
        );
        assert_still_due(&db, "u1").await;

        accounts
            .delete_one(doc! { "_id": "decoy" })
            .await
            .expect("delete the decoy account");
        let due = due_in_order(&db, &["u1"]).await;
        let deleted = delete_accounts_with(&db, due, |_| async { Ok(()) }).await;
        assert_eq!(deleted.unwrap(), swept(&["u1"], &[]));
        assert_deleted(&db, "u1").await;
    }

    /// Audit C11: the Sentry report of a skipped account names the account
    /// (the error alone does not) and the step, and carries the error.
    /// Both skip paths (the payments cascade and `skip_account`) report
    /// through `report_skip`. Mutation: the id dropped from the message.
    #[test]
    fn a_skipped_account_is_reported_with_its_id() {
        let err = create_error!(InternalError);
        let report = skip_report("01ACCOUNTID", "deleting its user failed", &err);
        for needle in ["01ACCOUNTID", "deleting its user failed", "InternalError"] {
            assert!(
                report.contains(needle),
                "the report must carry `{needle}`: {report}"
            );
        }

        const SOURCE: &str = include_str!("delete_accounts.rs");
        let shipping = &SOURCE[..SOURCE.find("#[cfg(test)]").expect("the tests")];
        assert_eq!(
            shipping.matches("report_skip(").count(),
            3,
            "the cascade branch and `skip_account` report through `report_skip` \
             (plus its definition): {shipping}"
        );
        assert!(
            !shipping.contains("capture_error("),
            "no skip may be reported without the account id"
        );
    }

    /// A fresh test database on the driver `TEST_DB` names (which must be
    /// set: `DatabaseInfo::Test` panics without it rather than reach the
    /// configured database). Migrated, so MongoDB has the Prot indexes (the
    /// ledger's unique key among them). The guard drops it when the test
    /// ends, panics included.
    async fn migrated_test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        db.migrate_database().await.expect("schema");
        (db, guard)
    }

    /// Credit `amount` Prot to `user`'s wallet under `key`, as a purchase
    async fn credit_prot(db: &Database, user: &str, key: &str, amount: i64) {
        db.apply_prot_posting(&ProtPosting {
            key: key.to_string(),
            kind: ProtEntryKind::Purchase,
            debit: PROT_SYS_ISSUED.to_string(),
            credit: prot_user_account(user),
            amount: ProtAmount::Exact(amount),
            debit_floor: 0,
            actor: PROT_ACTOR_PAYMENTS.to_string(),
            reference: ProtRef::default(),
            reason: None,
            created_at: revolt_database::now_ms(),
        })
        .await
        .unwrap();
    }

    /// Support takes `amount` Prot out of `user`'s wallet by hand
    async fn debit_by_admin(db: &Database, user: &str, nonce: &str, amount: i64) {
        db.apply_prot_posting(&ProtPosting {
            key: prot_key_admin("01ADMIN0000000000000000000", nonce),
            kind: ProtEntryKind::AdminAdjust,
            debit: prot_user_account(user),
            credit: PROT_SYS_ADJUST.to_string(),
            amount: ProtAmount::Exact(amount),
            debit_floor: 0,
            actor: "01ADMIN0000000000000000000".to_string(),
            reference: ProtRef::default(),
            reason: Some("settled by hand".to_string()),
            created_at: revolt_database::now_ms(),
        })
        .await
        .unwrap();
    }

    /// `user`'s wallet balance (0 without a wallet)
    async fn wallet(db: &Database, user: &str) -> i64 {
        db.fetch_prot_account(&prot_user_account(user))
            .await
            .unwrap()
            .map_or(0, |account| account.balance)
    }

    /// How many forfeit rows debit `user`'s wallet
    async fn forfeit_rows(db: &Database, user: &str) -> usize {
        db.fetch_prot_entries_by_account(&prot_user_account(user), None, 100)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.kind == ProtEntryKind::Forfeit)
            .count()
    }

    /// Forfeit pass `n` of `user`'s wallet moved `amount` to sys:forfeited
    async fn assert_forfeited(db: &Database, user: &str, n: u64, amount: i64) {
        let row = db
            .fetch_prot_entry_by_key(&prot_key_forfeit(user, n))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("forfeit pass {n} of {user}"));
        assert_eq!(row.kind, ProtEntryKind::Forfeit);
        assert_eq!(row.debit, prot_user_account(user));
        assert_eq!(row.credit, PROT_SYS_FORFEITED);
        assert_eq!(row.amount, amount);
        assert_eq!(row.actor, PROT_ACTOR_DELETION);
    }

    /// An owner holding Prot: the delete cascade removes their server, then
    /// the whole wallet is forfeited in one pass. The forfeit runs without a
    /// payments config too, and another user's wallet is not touched.
    #[tokio::test]
    async fn an_owner_holding_prot_loses_their_server_and_forfeits_the_wallet() {
        let (db, _teardown) = migrated_test_db().await;
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;
        let owner = db.fetch_user("u1").await.unwrap();
        let (server, _) = Server::create(
            &db,
            DataCreateServer {
                name: "Owned".to_string(),
                description: None,
                nsfw: None,
                protected_mode: None,
            },
            &owner,
            true,
        )
        .await
        .unwrap();
        credit_prot(&db, "u1", &prot_key_purchase("01ORDERU1"), 1_250).await;
        credit_prot(&db, "u2", &prot_key_purchase("01ORDERU2"), 300).await;
        schedule_deletion(&db, "u1").await;

        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 1);
        delete_accounts(&db, None, accounts).await.unwrap();

        assert_deleted(&db, "u1").await;
        assert!(
            db.fetch_server(&server.id).await.is_err(),
            "the owned server is deleted"
        );
        assert_forfeited(&db, "u1", 1, 1_250).await;
        assert_eq!(forfeit_rows(&db, "u1").await, 1);
        assert_eq!(wallet(&db, "u1").await, 0);

        // Only the deleted account's wallet moves
        assert_eq!(wallet(&db, "u2").await, 300);
        assert_eq!(forfeit_rows(&db, "u2").await, 0);
    }

    /// A forfeit that fails stops the deletion of that account only. The
    /// cascade has already run (the user is anonymised), but the account is
    /// not marked deleted and stays due; the next run repeats the cascade on
    /// the anonymised user and, once the forfeit goes through, deletes it.
    #[tokio::test]
    async fn a_failed_forfeit_keeps_the_account_due_for_the_next_run() {
        let (db, _teardown) = migrated_test_db().await;
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;
        // A row with another payload already holds u1's first forfeit key, so
        // its forfeit pass is refused (ProtIdempotencyConflict) on any run
        credit_prot(&db, "u1", &prot_key_forfeit("u1", 1), 500).await;
        credit_prot(&db, "u2", &prot_key_purchase("01ORDERU2"), 200).await;
        schedule_deletion(&db, "u1").await;
        schedule_deletion(&db, "u2").await;

        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 2);
        delete_accounts_with(&db, accounts, |_| async { Ok(()) })
            .await
            .unwrap();

        // u2 went ahead
        assert_deleted(&db, "u2").await;
        assert_forfeited(&db, "u2", 1, 200).await;
        assert_eq!(wallet(&db, "u2").await, 0);

        // u1 is anonymised but not marked deleted, and keeps its Prot
        let kept = db.fetch_user("u1").await.unwrap();
        assert_ne!(
            kept.flags.unwrap_or_default() & UserFlags::Deleted as i32,
            0,
            "the delete cascade ran before the forfeit"
        );
        assert!(matches!(
            db.fetch_account("u1").await.unwrap().deletion,
            Some(DeletionInfo::Scheduled { .. })
        ));
        assert_eq!(wallet(&db, "u1").await, 500);
        assert_eq!(forfeit_rows(&db, "u1").await, 0);
        let due = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(
            due.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            ["u1"],
            "u1 is still due"
        );

        // Support empties the wallet by hand; the next run has nothing to
        // forfeit and deletes the account
        debit_by_admin(&db, "u1", "settle", 500).await;
        delete_accounts_with(&db, due, |_| async { Ok(()) })
            .await
            .unwrap();
        assert_deleted(&db, "u1").await;
        assert_eq!(wallet(&db, "u1").await, 0);
        assert_eq!(forfeit_rows(&db, "u1").await, 0);
        assert!(db
            .fetch_accounts_due_for_deletion()
            .await
            .unwrap()
            .is_empty());
    }

    /// Prot credited to a wallet after an earlier forfeit pass (a run that
    /// forfeited it and then failed to mark the account deleted), while the
    /// account is still due: the next run forfeits it under the next key
    #[tokio::test]
    async fn prot_credited_after_an_earlier_forfeit_pass_is_forfeited_under_the_next_key() {
        let (db, _teardown) = migrated_test_db().await;
        insert_user(&db, "u1").await;
        schedule_deletion(&db, "u1").await;
        credit_prot(&db, "u1", &prot_key_purchase("01ORDERA"), 400).await;
        let first = db
            .forfeit_prot_wallet("u1", revolt_database::now_ms())
            .await
            .unwrap()
            .expect("the first pass");
        assert_eq!(first.entry().key, prot_key_forfeit("u1", 1));
        credit_prot(&db, "u1", &prot_key_purchase("01ORDERB"), 150).await;

        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 1);
        delete_accounts_with(&db, accounts, |_| async { Ok(()) })
            .await
            .unwrap();

        assert_deleted(&db, "u1").await;
        assert_forfeited(&db, "u1", 1, 400).await;
        assert_forfeited(&db, "u1", 2, 150).await;
        assert_eq!(forfeit_rows(&db, "u1").await, 2);
        assert_eq!(wallet(&db, "u1").await, 0);
    }

    /// No wallet, or an emptied one: nothing is written to the ledger and the
    /// deletion goes ahead
    #[tokio::test]
    async fn an_account_without_prot_is_deleted_without_a_ledger_row() {
        let (db, _teardown) = migrated_test_db().await;
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;
        credit_prot(&db, "u2", &prot_key_purchase("01ORDERU2"), 100).await;
        debit_by_admin(&db, "u2", "empty", 100).await;
        schedule_deletion(&db, "u1").await;
        schedule_deletion(&db, "u2").await;

        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 2);
        delete_accounts_with(&db, accounts, |_| async { Ok(()) })
            .await
            .unwrap();

        assert_deleted(&db, "u1").await;
        assert_deleted(&db, "u2").await;
        assert!(db
            .fetch_prot_account(&prot_user_account("u1"))
            .await
            .unwrap()
            .is_none());
        assert_eq!(forfeit_rows(&db, "u1").await, 0);
        assert_eq!(forfeit_rows(&db, "u2").await, 0);
        assert!(db
            .fetch_prot_entry_by_key(&prot_key_forfeit("u2", 1))
            .await
            .unwrap()
            .is_none());
    }

    /// Support credits `amount` Prot to `user`'s wallet by hand: not a
    /// purchase, so none of it is held back from a pledge (D17)
    async fn credit_by_admin(db: &Database, user: &str, nonce: &str, amount: i64) {
        db.apply_prot_posting(&ProtPosting {
            key: prot_key_admin("01ADMIN0000000000000000000", nonce),
            kind: ProtEntryKind::AdminAdjust,
            debit: PROT_SYS_ADJUST.to_string(),
            credit: prot_user_account(user),
            amount: ProtAmount::Exact(amount),
            debit_floor: 0,
            actor: "01ADMIN0000000000000000000".to_string(),
            reference: ProtRef::default(),
            reason: Some("credited by hand".to_string()),
            created_at: revolt_database::now_ms(),
        })
        .await
        .unwrap();
    }

    /// A new server `owner` owns and its Funding launch goal (target 5,000)
    async fn open_launch_goal(
        db: &Database,
        owner: &str,
        rules: &ProtTankRules,
    ) -> (Server, ProtGoal) {
        let user = db.fetch_user(owner).await.unwrap();
        let (server, _) = Server::create(
            db,
            DataCreateServer {
                name: format!("{owner}'s"),
                description: None,
                nsfw: None,
                protected_mode: None,
            },
            &user,
            true,
        )
        .await
        .unwrap();

        let now = revolt_database::now_ms();
        let goal = db
            .create_prot_goal(&ProtGoal {
                id: ulid::Ulid::new().to_string(),
                kind: ProtGoalKind::Launch,
                server_id: server.id.clone(),
                channel_id: None,
                tank_id: None,
                created_by: owner.to_string(),
                create_nonce: ulid::Ulid::new().to_string(),
                slots: 10,
                days: Some(30),
                daily_cost: rules.daily_cost(10).expect("a slot tier"),
                base_daily_cost: None,
                target_prot: 5_000,
                pledged_total: 0,
                state: ProtGoalState::Funding,
                deadline_at: now + 30 * 86_400_000,
                funded_at: None,
                launch_deadline_at: None,
                launched_at: None,
                closed_at: None,
                refund7_done: false,
                open_key: Some(format!("launch:{}", server.id)),
                version: 0,
                created_at: now,
                updated_at: now,
                plan: ProtPlan::Channel,
            })
            .await
            .unwrap();
        (server, goal)
    }

    /// `user` pledges `amount` from the wallet into `goal`; the Held pledge
    async fn pledge(
        db: &Database,
        user: &str,
        goal: &ProtGoal,
        amount: i64,
        rules: &ProtTankRules,
    ) -> ProtPledge {
        let outcome = db
            .pledge_prot(&ProtPledgeInput {
                user_id: user.to_string(),
                goal_id: goal.id.clone(),
                amount,
                nonce: ulid::Ulid::new().to_string(),
                rules: rules.clone(),
                now: revolt_database::now_ms(),
            })
            .await
            .unwrap();
        assert_eq!(outcome.pledge.state, ProtPledgeState::Held);
        outcome.pledge
    }

    async fn pledge_now(db: &Database, id: &str) -> ProtPledge {
        db.fetch_prot_pledge(id).await.unwrap().expect("the pledge")
    }

    async fn goal_now(db: &Database, id: &str) -> ProtGoal {
        db.fetch_prot_goal(id).await.unwrap().expect("the goal")
    }

    /// Everything the forfeit passes took out of `user`'s wallet
    async fn forfeited_from_wallet(db: &Database, user: &str) -> i64 {
        db.fetch_prot_entries_by_account(&prot_user_account(user), None, 100)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.kind == ProtEntryKind::Forfeit)
            .map(|row| row.amount)
            .sum()
    }

    /// S5b 9.6 (D11): the held pledges are forfeited AFTER the delete
    /// cascade and before the wallet. u1 pledged into the launch goal of
    /// its own server and into the goal of u2's server. The cascade deletes
    /// u1's server and cancels its goal, which RETURNS that pledge to the
    /// wallet; only the pledge into u2's goal is forfeited from its hold,
    /// and the wallet forfeit then takes what came back with the rest. u2's
    /// own pledge is untouched. Both drivers. Control: forfeit the held
    /// pledges before `user.delete` (the own-goal pledge is then Forfeited
    /// from its hold, never Returned).
    #[tokio::test]
    async fn account_deletion_forfeits_held_pledges_after_the_cascade() {
        let (db, _teardown) = migrated_test_db().await;
        insert_user(&db, "u1").await;
        insert_user(&db, "u2").await;
        let rules = ProtTankRules::from_config(&revolt_config::ProtectionFeatures::default())
            .expect("the default Prot config is valid");
        let (own_server, own_goal) = open_launch_goal(&db, "u1", &rules).await;
        let (_, other_goal) = open_launch_goal(&db, "u2", &rules).await;

        credit_by_admin(&db, "u1", "u1", 1_500).await;
        credit_by_admin(&db, "u2", "u2", 400).await;
        let own = pledge(&db, "u1", &own_goal, 700, &rules).await;
        let other = pledge(&db, "u1", &other_goal, 300, &rules).await;
        let theirs = pledge(&db, "u2", &other_goal, 400, &rules).await;
        assert_eq!(wallet(&db, "u1").await, 500);
        schedule_deletion(&db, "u1").await;

        let accounts = db.fetch_accounts_due_for_deletion().await.unwrap();
        assert_eq!(accounts.len(), 1);
        delete_accounts(&db, None, accounts).await.unwrap();

        assert_deleted(&db, "u1").await;
        assert!(
            db.fetch_server(&own_server.id).await.is_err(),
            "the owned server is deleted"
        );

        // The cascade cancelled the own server's goal and returned that
        // pledge to the wallet; it never left its hold any other way
        assert_eq!(
            goal_now(&db, &own_goal.id).await.state,
            ProtGoalState::Cancelled
        );
        assert_eq!(
            pledge_now(&db, &own.id).await.state,
            ProtPledgeState::Returned
        );
        let returned = db
            .fetch_prot_entry_by_key(&prot_key_pledge_return(&own.id))
            .await
            .unwrap()
            .expect("the pledge return");
        assert_eq!(
            (returned.kind, returned.amount),
            (ProtEntryKind::PledgeReturn, 700)
        );
        assert!(
            db.fetch_prot_entry_by_key(&prot_key_forfeit_hold(&own.id))
                .await
                .unwrap()
                .is_none(),
            "a pledge the cascade returned is never forfeited from its hold"
        );

        // The pledge into u2's goal left its hold to sys:forfeited
        assert_eq!(
            pledge_now(&db, &other.id).await.state,
            ProtPledgeState::Forfeited
        );
        let row = db
            .fetch_prot_entry_by_key(&prot_key_forfeit_hold(&other.id))
            .await
            .unwrap()
            .expect("the forfeit-hold row");
        assert_eq!((row.kind, row.amount), (ProtEntryKind::ForfeitHold, 300));
        assert_eq!(row.debit, prot_hold_account(&other_goal.id));
        assert_eq!(row.credit, PROT_SYS_FORFEITED);

        // The wallet forfeit took the returned 700 with the 500 left
        assert_eq!(wallet(&db, "u1").await, 0);
        assert_eq!(forfeited_from_wallet(&db, "u1").await, 1_200);

        // u2's pledge, and the goal it funds, are untouched
        let theirs = pledge_now(&db, &theirs.id).await;
        assert_eq!(
            (theirs.state, theirs.remaining),
            (ProtPledgeState::Held, 400)
        );
        let other_goal = goal_now(&db, &other_goal.id).await;
        assert_eq!(
            (other_goal.state, other_goal.pledged_total),
            (ProtGoalState::Funding, 400)
        );
        assert_eq!(wallet(&db, "u2").await, 0);
    }

    /// The ids of `accounts`, in order
    fn ids(accounts: &[Account]) -> Vec<String> {
        accounts.iter().map(|account| account.id.clone()).collect()
    }

    /// The retry backoff, on an explicit clock: an account whose deletion
    /// failed is held back until `RETRY_AFTER` after that run ended (the
    /// next minute's sweep skips it), then tried again; a deleted one is
    /// forgotten, and so is one no longer due. Mutations: `ready` ignoring
    /// the map, `record` not inserting the failures, the prune dropped.
    #[test]
    fn a_failed_account_waits_an_hour_before_it_is_tried_again() {
        let one = |id: &str| vec![disabled_account(id)];
        let start = Instant::now();
        let mut backoff = RetryBackoff::default();

        // Nothing recorded: every due account is tried
        let first = backoff.ready(vec![disabled_account("u1"), disabled_account("u2")], start);
        assert_eq!(ids(&first), ["u1", "u2"]);

        // u1 failed, u2 was deleted
        let ended = start + Duration::from_secs(5);
        backoff.record(&swept(&["u2"], &["u1"]), ended);
        assert_eq!(backoff.waiting(), 1, "only the failed account waits");

        // The next sweep a minute on, and one a second before the hour,
        // leave u1 out; an account newly due is not held back by it
        assert!(backoff.ready(one("u1"), ended + SWEEP_EVERY).is_empty());
        let almost = ended + RETRY_AFTER - Duration::from_secs(1);
        assert!(backoff.ready(one("u1"), almost).is_empty());
        let mixed = backoff.ready(vec![disabled_account("u1"), disabled_account("u3")], almost);
        assert_eq!(ids(&mixed), ["u3"]);

        // At the hour it is tried again
        let retry = ended + RETRY_AFTER;
        assert_eq!(ids(&backoff.ready(one("u1"), retry)), ["u1"]);

        // It fails again: another hour from the end of that run
        let ended_again = retry + Duration::from_secs(5);
        backoff.record(&swept(&[], &["u1"]), ended_again);
        assert!(backoff.ready(one("u1"), retry + SWEEP_EVERY).is_empty());
        let next = ended_again + RETRY_AFTER;
        assert_eq!(ids(&backoff.ready(one("u1"), next)), ["u1"]);

        // Deleted: forgotten
        backoff.record(&swept(&["u1"], &[]), next);
        assert_eq!(backoff.waiting(), 0, "a deleted account is forgotten");

        // An account that fails and then stops being due is forgotten, so
        // a fresh schedule for it later is tried at once
        backoff.record(&swept(&[], &["u4"]), next);
        assert_eq!(backoff.waiting(), 1);
        assert!(backoff.ready(Vec::new(), next + SWEEP_EVERY).is_empty());
        assert_eq!(
            backoff.waiting(),
            0,
            "an account no longer due is forgotten"
        );
        let rescheduled = backoff.ready(one("u4"), next + SWEEP_EVERY * 2);
        assert_eq!(ids(&rescheduled), ["u4"]);
    }

    /// A session of `user_id` with the token `token-{id}`
    fn session(id: &str, user_id: &str) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: false,
        }
    }

    /// The ids of the sessions of `user_id`, sorted
    async fn session_ids(db: &Database, user_id: &str) -> Vec<String> {
        let mut ids: Vec<String> = db
            .fetch_sessions(user_id)
            .await
            .unwrap()
            .into_iter()
            .map(|session| session.id)
            .collect();
        ids.sort();
        ids
    }

    /// The sweep deletes every session of each account it tries, before
    /// any step that can fail: the account deleted and the account whose
    /// payments cascade failed (still due) both lose all their sessions,
    /// and a deleted session's token no longer resolves. Another user's
    /// session is kept. Both drivers. Mutation: the `delete_all_sessions`
    /// call dropped, or moved after the cascade.
    #[tokio::test]
    async fn the_sweep_deletes_the_sessions_of_the_accounts_it_tries() {
        let (db, _guard) = test_db().await;
        for id in ["u1", "u2", "u3"] {
            insert_user(&db, id).await;
        }
        schedule_deletion(&db, "u1").await;
        schedule_deletion(&db, "u2").await;
        db.save_account(&Account {
            disabled: false,
            ..disabled_account("u3")
        })
        .await
        .unwrap();
        for (id, user_id) in [("s1a", "u1"), ("s1b", "u1"), ("s2", "u2"), ("s3", "u3")] {
            db.save_session(&session(id, user_id)).await.unwrap();
        }
        assert_eq!(session_ids(&db, "u1").await, ["s1a", "s1b"]);
        assert_eq!(session_ids(&db, "u2").await, ["s2"]);

        // u2's payments cascade fails this run
        let due = due_in_order(&db, &["u1", "u2"]).await;
        let outcome = delete_accounts_with(&db, due, |user_id| async move {
            if user_id == "u2" {
                Err(create_error!(InternalError))
            } else {
                Ok(())
            }
        })
        .await;
        assert_eq!(outcome.unwrap(), swept(&["u1"], &["u2"]));

        assert_deleted(&db, "u1").await;
        assert!(
            session_ids(&db, "u1").await.is_empty(),
            "the deleted account has no session left"
        );
        assert!(db.fetch_session_by_token("token-s1a").await.is_err());

        assert_not_anonymised(&db, "u2").await;
        assert_still_due(&db, "u2").await;
        assert!(
            session_ids(&db, "u2").await.is_empty(),
            "the account whose deletion waits for a retry has no session left"
        );

        assert_eq!(session_ids(&db, "u3").await, ["s3"], "u3 keeps its session");
    }
}
