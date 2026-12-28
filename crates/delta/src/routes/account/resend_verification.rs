//! Resend account verification email
//! POST /account/reverify
use std::time::Duration;

use tokio::time::sleep;
use rocket::{serde::json::Json, State};
use rocket_empty::EmptyResponse;
use revolt_result::Result;
use revolt_database::{Account, Database, util::{email::validate_lookup_email, captcha::check_captcha}, EmailVerification};
use revolt_models::v0;

/// # Resend Verification
///
/// Resend account creation verification email.
#[openapi(tag = "Account")]
#[post("/reverify", data = "<data>")]
pub async fn resend_verification(
    db: &State<Database>,
    data: Json<v0::DataResendVerification>,
) -> Result<EmptyResponse> {
    let data = data.into_inner();

    // Random jitter from 0-1000ms
    sleep(Duration::from_millis((rand::random::<f32>() * 1000.) as u64)).await;

    // Check Captcha token
    check_captcha(data.captcha.as_deref()).await?;

    // Make sure email is valid and not blocked. The address is only used
    // to find an account, so of `.invalid` just the stand-in domain is
    // refused: an account that stores another `.invalid` address is found.
    validate_lookup_email(&data.email)?;

    // From this point on, do not report failure to the
    // remote client, as this will open us up to user enumeration.

    // Try to find the relevant account. The wrapper normalises the email
    // and never matches an account that has no email. Such an account is
    // stored `Verified`, which below would mean "send a password reset":
    // the filter keeps it out if the lookup ever changes.
    if let Ok(Some(account)) = Account::fetch_by_email(db, &data.email)
        .await
        .map(|found| found.filter(|account| account.real_email().is_some()))
    {
        if let Err(error) = mail_link(db, account, &data.email).await {
            revolt_config::capture_error(&error);
        }
    }

    // Never fail this route,
    // You may open the application to email enumeration otherwise.
    Ok(EmptyResponse)
}

/// Mail the link that `account`, the copy the lookup returned, calls for.
///
/// An account can be verified between the lookup and the write. It then
/// stays verified and gets what a verified account gets here.
async fn mail_link(db: &Database, mut account: Account, email: &str) -> Result<()> {
    if let EmailVerification::Pending { .. } = account.verification {
        // Resend if not verified yet
        if account.renew_email_verification(db).await? {
            return Ok(());
        }

        // Nothing was written or mailed, so go by what is stored now. An
        // account that is gone, or a failed read, answers like an unknown
        // address.
        match Account::fetch_by_email(db, email).await {
            Ok(Some(stored)) => account = stored,
            _ => return Ok(()),
        }
    }

    match account.verification {
        EmailVerification::Verified => {
            // Send password reset if already verified
            account.start_password_reset(db, true).await
        }
        // Still pending after the attempt above: this server sends no mail
        EmailVerification::Pending { .. } => Ok(()),
        // Ignore if pending for another email,
        // this should be re-initiated from settings.
        EmailVerification::Moving { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{Account, EmailVerification};
    use crate::{
        rocket,
        util::test::{without_comments, without_whitespace, Mail, TestHarness},
    };
    use rocket::http::{ContentType, Status};
    use revolt_result::{Error, ErrorType};

    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        let harness = TestHarness::new().await;

        let mut account = Account::new(
            &harness.db,
            "resend_verification@smtp.test".into(),
            "password".into(),
            false,
        )
        .await
        .unwrap();

        account.verification = EmailVerification::Pending {
            token: "".into(),
            expiry: Timestamp::now_utc(),
        };

        account.save(&harness.db).await.unwrap();

        let res = harness.client
            .post("/auth/account/reverify")
            .header(ContentType::JSON)
            .body(
                json!({
                    "email": "resend_verification@smtp.test",
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);

        let (_, code) = harness.assert_email("resend_verification@smtp.test").await;
        let res = harness.client
            .post(format!("/auth/account/verify/{code}"))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Ok);
    }

    #[test]
    fn success_unknown() {
        crate::util::test::rt().block_on(success_unknown_case())
    }

    async fn success_unknown_case() {
        let harness = TestHarness::new().await;

        let res = harness.client
            .post("/auth/account/reverify")
            .header(ContentType::JSON)
            .body(
                json!({
                    "email": "smtptest1@insrt.uk",
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);
    }

    #[test]
    fn fail_bad_email() {
        crate::util::test::rt().block_on(fail_bad_email_case())
    }

    async fn fail_bad_email_case() {
        let harness = TestHarness::new().await;

        let res = harness.client
            .post("/auth/account/reverify")
            .header(ContentType::JSON)
            .body(
                json!({
                    "email": "invalid",
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::BadRequest);
        assert!(matches!(
            res.into_json::<Error>().await.unwrap().error_type,
            ErrorType::IncorrectData { .. },
        ));
    }

    /// Status and raw body of a resend request for `email`
    async fn request_resend(harness: &TestHarness, email: &str) -> (Status, String) {
        let res = harness
            .client
            .post("/auth/account/reverify")
            .header(ContentType::JSON)
            .body(json!({ "email": email }).to_string())
            .dispatch()
            .await;

        let status = res.status();
        (status, res.into_string().await.unwrap_or_default())
    }

    /// Every mail maildev holds for `mailbox`, left in place
    async fn mail_to(mailbox: &str) -> Vec<Mail> {
        reqwest::Client::new()
            .get("http://localhost:14080/api/email")
            .send()
            .await
            .expect("maildev unreachable on :14080; is `stoatchat-maildev-1` running?")
            .json::<Vec<Mail>>()
            .await
            .expect("maildev did not return `Vec<Mail>`")
            .into_iter()
            .filter(|mail| {
                mail.envelope
                    .to
                    .iter()
                    .any(|to| to.address.eq_ignore_ascii_case(mailbox))
            })
            .collect()
    }

    /// Store an account that waits for its verification under `token`, and
    /// return the copy read back
    async fn waiting_account(harness: &TestHarness, mailbox: &str, token: &str) -> Account {
        let mut account = Account::new(&harness.db, mailbox.into(), "password".into(), false)
            .await
            .unwrap();
        account.verification = EmailVerification::Pending {
            token: token.into(),
            expiry: Timestamp::now_utc()
                .checked_add(Duration::minutes(10))
                .unwrap(),
        };
        account.save(&harness.db).await.unwrap();

        harness.db.fetch_account(&account.id).await.unwrap()
    }

    /// Fails if: a resend that read the account before it was verified puts
    /// it back to pending, mails a verification link for it, or skips the
    /// password reset a verified account gets here.
    #[test]
    fn an_account_verified_since_the_lookup_stays_verified() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let mailbox = format!("{}@smtp.test", TestHarness::rand_string());
            let token = TestHarness::rand_string();
            let stale = waiting_account(&harness, &mailbox, &token).await;

            assert!(harness
                .db
                .confirm_email_verification(&stale.id, &token)
                .await
                .unwrap());
            assert!(
                matches!(stale.verification, EmailVerification::Pending { .. }),
                "the control: a stale copy"
            );

            let id = stale.id.clone();
            super::mail_link(&harness.db, stale, &mailbox)
                .await
                .expect("the answer must not tell the two states apart");

            let stored = harness.db.fetch_account(&id).await.unwrap();
            assert_eq!(stored.verification, EmailVerification::Verified);

            // One mail, and it is the reset. A verification mail would have
            // been sent before it.
            let mut mail = mail_to(&mailbox).await;
            for _ in 0..100 {
                if !mail.is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                mail = mail_to(&mailbox).await;
            }
            let subjects: Vec<&str> = mail.iter().map(|mail| mail.subject.as_str()).collect();
            assert_eq!(subjects, ["reset_existing"]);

            let (_, code) = harness.assert_email(&mailbox).await;
            assert_eq!(
                stored.password_reset.map(|reset| reset.token),
                Some(code),
                "the mailed token is the stored one"
            );
        })
    }

    /// Fails if: a resend that read the account before it began a move to
    /// another address overwrites the move or starts a reset, or one for an
    /// account that is gone stores a row or answers with an error.
    #[test]
    fn a_moving_or_missing_account_is_left_alone() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let mailbox = format!("{}@smtp.test", TestHarness::rand_string());
            let token = TestHarness::rand_string();
            let stale = waiting_account(&harness, &mailbox, &token).await;

            let mut gone = stale.clone();
            gone.id = "01ACCOUNTRESENDGONE0000000".to_string();
            gone.email = format!("{}@smtp.test", TestHarness::rand_string());
            gone.email_normalised = gone.email.clone();
            let address = gone.email.clone();
            super::mail_link(&harness.db, gone, &address)
                .await
                .expect("an account that is gone answers like an unknown address");
            assert!(harness
                .db
                .fetch_account("01ACCOUNTRESENDGONE0000000")
                .await
                .is_err());

            harness
                .db
                .set_email_verification(
                    &stale.id,
                    &EmailVerification::Moving {
                        new_email: format!("{}@smtp.test", TestHarness::rand_string()),
                        token: TestHarness::rand_string(),
                        expiry: Timestamp::now_utc(),
                    },
                )
                .await
                .unwrap();
            let before = harness.db.fetch_account(&stale.id).await.unwrap();

            super::mail_link(&harness.db, stale, &mailbox)
                .await
                .unwrap();
            assert_eq!(
                harness.db.fetch_account(&before.id).await.unwrap(),
                before,
                "nothing may be written"
            );
        })
    }

    /// Fails if: a mail that cannot be sent, or a write that fails, gives an
    /// answer an unknown address does not get.
    #[test]
    fn a_failure_after_the_lookup_is_not_answered() {
        let source = include_str!("resend_verification.rs");
        let (_, route) = source
            .split_once("pub async fn resend_verification(")
            .expect("the route");
        let (route, _) = route.split_once("\n\u{7d}\n").expect("the end of the route");
        let code = without_whitespace(&without_comments(route));

        let (_, after) = code
            .split_once("Account::fetch_by_email(db,&data.email)")
            .expect("the lookup");
        assert!(after.contains(
            "ifletErr(error)=mail_link(db,account,&data.email).await{\
             revolt_config::capture_error(&error);}"
        ));
        assert!(!after.contains('?'), "{after}");
        assert!(!after.contains("return"), "{after}");
    }

    /// Fails if: typing the stand-in address of an account with no email
    /// (as stored, or in another case) answers differently from a stand-in
    /// address nobody holds, or sends that account the password reset a
    /// `Verified` account gets here (a stored token or a mail), or touches
    /// its verification. `validate_lookup_email` refuses every
    /// `noemail.invalid` address before the lookup, so the answer compared
    /// here is that refusal; the lookup is pinned by
    /// `the_lookup_goes_through_the_wrapper`.
    #[test]
    fn typed_placeholder_gets_the_unknown_address_answer() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            let account = Account::new_passkey_signup(None).expect("a no-email account");
            account.save(&harness.db).await.unwrap();
            let before = harness.db.fetch_account(&account.id).await.unwrap();
            assert!(before.email_absent, "the seed must be stored");
            assert!(matches!(before.verification, EmailVerification::Verified));

            let nobody = format!("{}@noemail.invalid", TestHarness::rand_string());
            let unknown = request_resend(&harness, &nobody).await;

            for typed in [account.email.clone(), account.email.to_uppercase()] {
                assert_eq!(request_resend(&harness, &typed).await, unknown, "{typed}");
            }

            // The marker: a resend for an ordinary pending account,
            // requested after the ones above, has arrived
            let mailbox = format!("{}@smtp.test", TestHarness::rand_string());
            let mut pending = Account::new(&harness.db, mailbox.clone(), "password".into(), false)
                .await
                .unwrap();
            pending.verification = EmailVerification::Pending {
                token: "".into(),
                expiry: Timestamp::now_utc(),
            };
            pending.save(&harness.db).await.unwrap();
            assert_eq!(request_resend(&harness, &mailbox).await.0, Status::NoContent);
            harness.assert_email(&mailbox).await;

            assert!(
                mail_to(&account.email).await.is_empty(),
                "nothing may be mailed to a stand-in address"
            );

            let after = harness.db.fetch_account(&account.id).await.unwrap();
            assert!(after.password_reset.is_none(), "no reset token may be stored");
            assert!(matches!(after.verification, EmailVerification::Verified));
            assert_eq!(after.email, before.email);
            assert!(after.email_absent);
        })
    }

    /// Fails if: the route looks the typed address up in the stored email
    /// fields again instead of through `Account::fetch_by_email`, the one
    /// lookup that never matches an account with no email.
    #[test]
    fn the_lookup_goes_through_the_wrapper() {
        let source = include_str!("resend_verification.rs");
        let shipping = source.find("#[cfg(test)]").map_or(source, |end| &source[..end]);
        let code = without_whitespace(&without_comments(shipping));

        assert!(code.contains("Account::fetch_by_email(db,&data.email)"));
        assert!(!code.contains("fetch_account_by_normalised_email"));
        assert!(!code.contains("normalise_email"));
    }

    /// Fails if: an account that stores a `.invalid` address outside the
    /// stand-in domain is refused at this form or gets no mail: the address
    /// typed here only finds an account, it is not a new address.
    #[test]
    fn an_ordinary_invalid_address_gets_its_verification_resent() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            // Seeded as an ordinary account, then given the old address
            let local = TestHarness::rand_string();
            let email = format!("{local}@sloga.invalid");
            let mut account = Account::new(
                &harness.db,
                format!("{local}@smtp.test"),
                "password".into(),
                false,
            )
            .await
            .unwrap();
            account.email = email.clone();
            account.email_normalised = email.clone();
            account.verification = EmailVerification::Pending {
                token: "".into(),
                expiry: Timestamp::now_utc(),
            };
            account.save(&harness.db).await.unwrap();

            assert_eq!(
                request_resend(&harness, &email).await,
                (Status::NoContent, String::new())
            );

            let (_, code) = harness.assert_email(&email).await;
            let stored = harness.db.fetch_account(&account.id).await.unwrap();
            assert!(
                matches!(
                    &stored.verification,
                    EmailVerification::Pending { token, .. } if *token == code
                ),
                "the mailed token is the stored one"
            );
        })
    }
}
