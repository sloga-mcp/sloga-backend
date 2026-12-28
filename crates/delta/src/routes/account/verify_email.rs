//! Verify an account
//! POST /verify/<code>
use rocket::{serde::json::Json, State};
use revolt_database::{
    util::email::{is_invalid_tld_address, normalise_email},
    Account, Database, EmailVerification, MFATicket,
};
use revolt_result::{create_error, Result};
use revolt_models::v0;

/// # Verify Email
///
/// Verify an email address.
#[openapi(tag = "Account")]
#[post("/verify/<code>")]
pub async fn verify_email(
    db: &State<Database>,
    code: String,
) -> Result<Json<v0::ResponseVerify>> {
    // Find the account. This lookup is also the expiry check: the writes
    // that spend the token match the token and not its expiry.
    let account = db
        .fetch_account_with_email_verification(&code)
        .await?;

    confirm_code(db, account, &code).await.map(Json)
}

/// Spend the token `code` on `account`, the copy the lookup returned.
///
/// The copy only picks the branch and names the new address. Whether the
/// token is still good is settled by the stored account, in the write, so
/// a copy read before the token was spent changes nothing and gets nothing.
async fn confirm_code(db: &Database, account: Account, code: &str) -> Result<v0::ResponseVerify> {
    // This link is for accounts that already have an email (password and
    // OAuth accounts). An account with no email gets its first address
    // through a code typed into the app, never through a link, and is never
    // waiting on one: should a token be found on such an account anyway, it
    // answers as an unknown token does. No email is moved onto it and no
    // login ticket is handed out.
    if account.real_email().is_none() {
        return Err(create_error!(InvalidToken));
    }

    // Whether this confirms a move to a new address, not a first address
    let moved = matches!(account.verification, EmailVerification::Moving { .. });

    // Spend the token first, and hand something out only if that applied
    let response = if let EmailVerification::Moving { new_email, .. } = &account.verification {
        // Nobody moves to a `.invalid` address
        if is_invalid_tld_address(new_email) {
            return Err(create_error!(InvalidToken));
        }

        // Another account may have taken the address since the link was
        // mailed: look first and answer as an unknown token does. The write
        // below refuses a taken address too, with the same answer, should
        // one be taken between this lookup and it.
        if let Some(holder) = Account::fetch_by_email(db, new_email).await? {
            if holder.id != account.id {
                return Err(create_error!(InvalidToken));
            }
        }

        // Store the new address, verified. It applies only while the
        // account is still moving with this token, so a link works once
        let normalised = normalise_email(new_email.clone());
        if !db
            .confirm_email_move(&account.id, code, new_email, &normalised)
            .await?
        {
            return Err(create_error!(InvalidToken));
        }

        v0::ResponseVerify::NoTicket
    } else {
        // Mark as verified. It applies only while this token is still the
        // pending one, so of any number of requests with one link a single
        // one gets past here
        if !db.confirm_email_verification(&account.id, code).await? {
            return Err(create_error!(InvalidToken));
        }

        // The address is proven only now, so nothing from before may sign
        // in: the sessions, the passkeys and the MFA tickets go before the
        // login ticket is made. Should that fail, or saving the ticket
        // below, no ticket is handed out, the token is gone and the person
        // signs in with the password or resets it.
        account.clear_sign_in_state(db).await?;

        // The login ticket skips the second factor, so an account that has
        // one gets none. Read again now that no session is left to turn it
        // on, as the copy above may be older than that.
        if db.fetch_account(&account.id).await?.mfa.is_active() {
            v0::ResponseVerify::NoTicket
        } else {
            let mut ticket = MFATicket::new(account.id.to_string(), false);
            ticket.authorised = true;
            ticket.save(db).await?;
            v0::ResponseVerify::WithTicket { ticket: ticket.into() }
        }
    };

    // A passkey recovery link mailed to the old address must not outlive
    // the move. The move is already stored, so a failure here is logged
    // and the request still succeeds: the link runs out on its own within
    // half an hour.
    if moved
        && crate::util::passkey_signup::revoke_recover_tokens(&account.id)
            .await
            .is_err()
    {
        log::error!(
            "passkeys: could not withdraw the recovery link of {} after its email moved",
            account.id
        );
    }

    Ok(response)
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::{Timestamp, Duration};
    use revolt_database::{Account, EmailVerification, MFATicket, Passkey, Totp};
    use crate::{
        rocket,
        util::test::{without_comments, without_whitespace, TestHarness},
    };
    use rocket::http::{ContentType, Status};
    use revolt_models::v0;
    use revolt_result::{Error, ErrorType};
    
    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        let harness = TestHarness::new().await;
        let (mut account, _, _) = harness.new_user().await;

        account.verification = EmailVerification::Pending {
            token: "token".into(),
            expiry: Timestamp::now_utc() + Duration::seconds(100),
        };

        account.save(&harness.db).await.unwrap();

        let res = harness.client.post("/auth/account/verify/token").dispatch().await;

        assert_eq!(res.status(), Status::Ok);

        // Make sure it was used and can't be used again
        assert!(harness.db
            .fetch_account_with_email_verification("token")
            .await
            .is_err());

        // Check that we can login using the received MFA ticket
        let response = res.into_json::<v0::ResponseVerify>().await
            .expect("`ResponseVerify`");

        if let v0::ResponseVerify::WithTicket { ticket } = response {
            let res = harness.client
                .post("/auth/session/login")
                .header(ContentType::JSON)
                .body(json!({ "mfa_ticket": ticket.token }).to_string())
                .dispatch()
                .await;

            assert_eq!(res.status(), Status::Ok);
            assert!(res.into_json::<v0::Session>().await.is_some());
        } else {
            panic!("Expected `ResponseVerify::WithTicket`");
        }
    }

    #[test]
    fn fail_invalid_token() {
        crate::util::test::rt().block_on(fail_invalid_token_case())
    }

    async fn fail_invalid_token_case() {
        let harness = TestHarness::new().await;

        let res = harness.client.post("/auth/account/verify/token").dispatch().await;

        assert_eq!(res.status(), Status::Unauthorized);
        assert!(matches!(
            res.into_json::<Error>().await.unwrap().error_type,
            ErrorType::InvalidToken,
        ));
    }

    /// Status and raw body of following the link for `token`
    async fn verify_answer(harness: &TestHarness, token: &str) -> (Status, String) {
        let res = harness
            .client
            .post(format!("/auth/account/verify/{token}"))
            .dispatch()
            .await;

        let status = res.status();
        (status, res.into_string().await.unwrap_or_default())
    }

    fn soon() -> Timestamp {
        Timestamp::now_utc() + Duration::seconds(100)
    }

    /// The answer an unknown token gets, checked to be `InvalidToken`
    async fn unknown_token_answer(harness: &TestHarness) -> (Status, String) {
        let unknown = verify_answer(harness, &TestHarness::rand_string()).await;
        assert_eq!(unknown.0, Status::Unauthorized);
        assert!(matches!(
            serde_json::from_str::<Error>(&unknown.1).unwrap().error_type,
            ErrorType::InvalidToken,
        ));
        unknown
    }

    /// Fails if: a link token found on an account with no email moves an
    /// address onto it (`Moving`) or hands out a login ticket for it
    /// (`Pending`), changes anything stored on it, or answers differently
    /// from an unknown token.
    #[test]
    fn a_no_email_account_is_never_touched() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let unknown = unknown_token_answer(&harness).await;

            let moving_to = format!("{}@stoat.chat", TestHarness::rand_string());
            for (row, verification) in [
                (
                    "moving",
                    EmailVerification::Moving {
                        new_email: moving_to.clone(),
                        token: TestHarness::rand_string(),
                        expiry: soon(),
                    },
                ),
                (
                    "pending",
                    EmailVerification::Pending {
                        token: TestHarness::rand_string(),
                        expiry: soon(),
                    },
                ),
            ] {
                let token = match &verification {
                    EmailVerification::Moving { token, .. }
                    | EmailVerification::Pending { token, .. } => token.clone(),
                    EmailVerification::Verified => unreachable!(),
                };

                let mut account = Account::new_passkey_signup(None).expect("a no-email account");
                account.verification = verification;
                account.save(&harness.db).await.unwrap();

                let before = harness.db.fetch_account(&account.id).await.unwrap();
                assert!(before.email_absent, "{}: the seed must be stored", row);
                assert_eq!(
                    harness
                        .db
                        .fetch_account_with_email_verification(&token)
                        .await
                        .expect("the control: the token is stored and found")
                        .id,
                    account.id,
                    "{row}"
                );

                assert_eq!(verify_answer(&harness, &token).await, unknown, "{row}");

                let after = harness.db.fetch_account(&account.id).await.unwrap();
                assert!(after.email_absent, "{}", row);
                assert_eq!(after.email, before.email, "{row}");
                assert_eq!(after.email_normalised, before.email_normalised, "{row}");
                assert!(
                    !matches!(after.verification, EmailVerification::Verified),
                    "{}: nothing is written, so the planted state is still there",
                    row
                );
                assert!(
                    Account::fetch_by_email(&harness.db, &moving_to)
                        .await
                        .unwrap()
                        .is_none(),
                    "{}: no account holds the address",
                    row
                );
            }
        })
    }

    /// Fails if: confirming a move to an address another account took in
    /// the meantime answers with a server error (the unique index refusing
    /// the save) or, on the reference driver, stores the same address on two
    /// accounts, instead of answering as an unknown token does and leaving
    /// both accounts as they were.
    #[test]
    fn a_move_to_a_taken_address_is_an_invalid_token() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let unknown = unknown_token_answer(&harness).await;

            let (mut mover, _, _) = harness.new_user().await;
            let (holder, _, _) = harness.new_user().await;

            let token = TestHarness::rand_string();
            mover.verification = EmailVerification::Moving {
                new_email: holder.email.to_uppercase(),
                token: token.clone(),
                expiry: soon(),
            };
            mover.save(&harness.db).await.unwrap();
            let before = harness.db.fetch_account(&mover.id).await.unwrap();

            assert_eq!(verify_answer(&harness, &token).await, unknown);

            let after = harness.db.fetch_account(&mover.id).await.unwrap();
            assert_eq!(after.email, before.email);
            assert_eq!(after.email_normalised, before.email_normalised);
            assert_eq!(
                Account::fetch_by_email(&harness.db, &holder.email)
                    .await
                    .unwrap()
                    .expect("the holder keeps the address")
                    .id,
                holder.id
            );
        })
    }

    /// Fails if: the taken-address check refuses an ordinary move to a free
    /// address, or a move back to the account's own address in another case.
    #[test]
    fn a_move_to_a_free_address_still_works() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for own_address in [false, true] {
                let (mut mover, _, _) = harness.new_user().await;
                let new_email = if own_address {
                    mover.email.to_uppercase()
                } else {
                    format!("{}@stoat.chat", TestHarness::rand_string())
                };

                let token = TestHarness::rand_string();
                mover.verification = EmailVerification::Moving {
                    new_email: new_email.clone(),
                    token: token.clone(),
                    expiry: soon(),
                };
                mover.save(&harness.db).await.unwrap();

                let (status, body) = verify_answer(&harness, &token).await;
                assert_eq!(status, Status::Ok, "{new_email}: {body}");

                let after = harness.db.fetch_account(&mover.id).await.unwrap();
                assert_eq!(after.email, new_email);
                assert!(matches!(after.verification, EmailVerification::Verified));
            }
        })
    }

    /// Whether a passkey recovery token still finds its account
    async fn recover_token_is_live(token: &str) -> bool {
        match crate::util::passkey_signup::peek_recover_token(token).await {
            Ok(_) => true,
            Err(error) => {
                assert!(
                    matches!(error.error_type, ErrorType::InvalidToken),
                    "expected `InvalidToken`, got {:?}",
                    error.error_type
                );
                false
            }
        }
    }

    /// Fails if: a passkey recovery link mailed before an email move still
    /// works once the move is confirmed (it went to the old mailbox); or
    /// the move withdraws another account's link; or a first verification,
    /// which moves nothing, withdraws the account's own.
    #[test]
    fn a_confirmed_move_withdraws_the_recovery_link() {
        crate::util::test::rt().block_on(async {
            use crate::util::passkey_signup::issue_recover_token;

            let harness = TestHarness::new().await;

            let (mut mover, _, _) = harness.new_user().await;
            let (bystander, _, _) = harness.new_user().await;
            let (mut newcomer, _, _) = harness.new_user().await;

            let mut tokens = vec![];
            for account in [&mover, &bystander, &newcomer] {
                let token = issue_recover_token(&account.id)
                    .await
                    .expect("redis")
                    .expect("the first token of the account");
                assert!(
                    recover_token_is_live(&token).await,
                    "the control: the token is live"
                );
                tokens.push(token);
            }

            let move_token = TestHarness::rand_string();
            let new_email = format!("{}@stoat.chat", TestHarness::rand_string());
            mover.verification = EmailVerification::Moving {
                new_email: new_email.clone(),
                token: move_token.clone(),
                expiry: soon(),
            };
            mover.save(&harness.db).await.unwrap();

            let first_token = TestHarness::rand_string();
            newcomer.verification = EmailVerification::Pending {
                token: first_token.clone(),
                expiry: soon(),
            };
            newcomer.save(&harness.db).await.unwrap();

            // A pending move withdraws nothing yet
            assert!(recover_token_is_live(&tokens[0]).await);

            for token in [&move_token, &first_token] {
                let (status, body) = verify_answer(&harness, token).await;
                assert_eq!(status, Status::Ok, "{body}");
            }
            assert_eq!(
                harness.db.fetch_account(&mover.id).await.unwrap().email,
                new_email,
                "the control: the move happened"
            );

            assert!(
                !recover_token_is_live(&tokens[0]).await,
                "the link mailed to the old address still works"
            );
            assert!(
                recover_token_is_live(&tokens[1]).await,
                "another account's link was withdrawn"
            );
            assert!(
                recover_token_is_live(&tokens[2]).await,
                "a first verification withdrew the link"
            );
        })
    }

    /// How many MFA tickets the account has. Counting removes them, so the
    /// next count starts from none.
    async fn take_tickets(harness: &TestHarness, account_id: &str) -> usize {
        harness
            .db
            .delete_mfa_tickets_for_account(account_id)
            .await
            .unwrap()
    }

    /// A user waiting for its first verification, with `token` as the code
    async fn pending_user(harness: &TestHarness, token: &str) -> Account {
        let (mut account, _, _) = harness.new_user().await;
        account.verification = EmailVerification::Pending {
            token: token.to_string(),
            expiry: soon(),
        };
        account.save(&harness.db).await.unwrap();
        account
    }

    /// Fails if: a code that is wrong, or one that was already used, makes
    /// a login ticket for the account or answers differently from an
    /// unknown token; or the right code makes anything but one ticket.
    #[test]
    fn a_wrong_or_used_code_mints_no_ticket() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let unknown = unknown_token_answer(&harness).await;

            let token = TestHarness::rand_string();
            let account = pending_user(&harness, &token).await;
            assert_eq!(
                take_tickets(&harness, &account.id).await,
                0,
                "the control: the account starts with no ticket"
            );

            // A wrong code
            assert_eq!(
                verify_answer(&harness, &TestHarness::rand_string()).await,
                unknown
            );
            assert_eq!(take_tickets(&harness, &account.id).await, 0);
            assert!(
                matches!(
                    harness
                        .db
                        .fetch_account(&account.id)
                        .await
                        .unwrap()
                        .verification,
                    EmailVerification::Pending { .. }
                ),
                "a wrong code verified the account"
            );

            // The right code makes one ticket
            let (status, body) = verify_answer(&harness, &token).await;
            assert_eq!(status, Status::Ok, "{body}");
            assert_eq!(
                take_tickets(&harness, &account.id).await,
                1,
                "the control: the count sees the ticket the right code made"
            );

            // The same code again
            assert_eq!(verify_answer(&harness, &token).await, unknown);
            assert_eq!(
                take_tickets(&harness, &account.id).await,
                0,
                "a used code made a ticket"
            );
        })
    }

    /// Fails if: a request that read the account before another request
    /// spent its code still gets a login ticket, or any answer but
    /// `InvalidToken`. No request can hold its copy still while the code is
    /// spent, so the copy is handed to the code behind the route.
    #[test]
    fn a_copy_read_before_the_code_was_spent_mints_no_ticket() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            let token = TestHarness::rand_string();
            let account = pending_user(&harness, &token).await;

            // The copy a second request holds after its lookup
            let stale = harness
                .db
                .fetch_account_with_email_verification(&token)
                .await
                .expect("the control: the code is stored and found");

            // The first request spends the code and gets its ticket
            let (status, body) = verify_answer(&harness, &token).await;
            assert_eq!(status, Status::Ok, "{body}");
            assert_eq!(
                take_tickets(&harness, &account.id).await,
                1,
                "the control: the first request got a ticket"
            );

            let late = super::confirm_code(&harness.db, stale, &token).await;
            assert!(
                matches!(
                    late.as_ref().map_err(|error| &error.error_type),
                    Err(ErrorType::InvalidToken)
                ),
                "expected `InvalidToken`, got {:?}",
                late
            );
            assert_eq!(
                take_tickets(&harness, &account.id).await,
                0,
                "the copy read before the code was spent got a ticket"
            );
            assert!(matches!(
                harness
                    .db
                    .fetch_account(&account.id)
                    .await
                    .unwrap()
                    .verification,
                EmailVerification::Verified
            ));
        })
    }

    /// Store a passkey for `user_id`; the credential is never verified here
    async fn add_passkey(harness: &TestHarness, user_id: &str) {
        harness
            .db
            .insert_passkey(&Passkey::new(
                user_id.to_string(),
                format!("credential-{}", TestHarness::rand_string()),
                webauthn_rs::prelude::Uuid::new_v4().to_string(),
                "{}".to_string(),
                "Phone".to_string(),
            ))
            .await
            .unwrap();
    }

    /// Fails if: a session, a passkey or an MFA ticket the account had
    /// before its first verification is still there after it; or a
    /// confirmed move to a new address removes any of the three.
    #[test]
    fn a_first_verification_removes_what_could_sign_in_before_it() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            let first_token = TestHarness::rand_string();
            let newcomer = pending_user(&harness, &first_token).await;

            let move_token = TestHarness::rand_string();
            let (mut mover, _, _) = harness.new_user().await;
            mover.verification = EmailVerification::Moving {
                new_email: format!("{}@stoat.chat", TestHarness::rand_string()),
                token: move_token.clone(),
                expiry: soon(),
            };
            mover.save(&harness.db).await.unwrap();

            let mut tickets = vec![];
            for id in [&newcomer.id, &mover.id] {
                add_passkey(&harness, id).await;
                let ticket = MFATicket::new(id.to_string(), true);
                ticket.save(&harness.db).await.unwrap();

                assert_eq!(
                    harness.db.fetch_sessions(id).await.unwrap().len(),
                    1,
                    "the control: a session is stored"
                );
                assert_eq!(
                    harness.db.count_passkeys(id).await.unwrap(),
                    1,
                    "the control: a passkey is stored"
                );
                assert!(
                    harness.db.fetch_ticket_by_token(&ticket.token).await.is_ok(),
                    "the control: a ticket is stored"
                );
                tickets.push(ticket.token);
            }

            // The first verification
            let (status, body) = verify_answer(&harness, &first_token).await;
            assert_eq!(status, Status::Ok, "{body}");
            assert!(
                harness
                    .db
                    .fetch_sessions(&newcomer.id)
                    .await
                    .unwrap()
                    .is_empty(),
                "a session outlived the first verification"
            );
            assert_eq!(
                harness.db.count_passkeys(&newcomer.id).await.unwrap(),
                0,
                "a passkey outlived the first verification"
            );
            assert!(
                harness.db.fetch_ticket_by_token(&tickets[0]).await.is_err(),
                "a ticket outlived the first verification"
            );

            // The move, and what the mover has after both
            let (status, body) = verify_answer(&harness, &move_token).await;
            assert_eq!(status, Status::Ok, "{body}");
            assert_eq!(harness.db.fetch_sessions(&mover.id).await.unwrap().len(), 1);
            assert_eq!(harness.db.count_passkeys(&mover.id).await.unwrap(), 1);
            assert!(harness.db.fetch_ticket_by_token(&tickets[1]).await.is_ok());
        })
    }

    /// Fails if: the link's login ticket is made before the old one is
    /// removed, so that it is removed as well and signs nobody in, or the
    /// account ends up with any session but the one the ticket made.
    #[test]
    fn the_login_ticket_signs_in_after_the_old_sessions_are_gone() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            let token = TestHarness::rand_string();
            let account = pending_user(&harness, &token).await;

            let (status, body) = verify_answer(&harness, &token).await;
            assert_eq!(status, Status::Ok, "{body}");
            let v0::ResponseVerify::WithTicket { ticket } =
                serde_json::from_str::<v0::ResponseVerify>(&body).expect("`ResponseVerify`")
            else {
                panic!("expected `ResponseVerify::WithTicket`")
            };

            let res = harness
                .client
                .post("/auth/session/login")
                .header(ContentType::JSON)
                .body(json!({ "mfa_ticket": ticket.token }).to_string())
                .dispatch()
                .await;
            assert_eq!(res.status(), Status::Ok);
            let session = res.into_json::<v0::Session>().await.expect("`Session`");

            let stored = harness.db.fetch_sessions(&account.id).await.unwrap();
            assert_eq!(
                stored.iter().map(|session| &session.id).collect::<Vec<_>>(),
                [&session.id],
                "the only session is the one the ticket made"
            );
        })
    }

    /// Fails if: verifying an account that has an authenticator turned on
    /// hands out a login ticket, which would sign in without it, whether
    /// the copy the request read shows the authenticator or is older; or
    /// the account is not verified.
    #[test]
    fn an_account_with_a_second_factor_gets_no_ticket() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for older_copy in [false, true] {
                let token = TestHarness::rand_string();
                let mut account = pending_user(&harness, &token).await;

                // The copy a request holds that read the account just before
                let copy = harness
                    .db
                    .fetch_account_with_email_verification(&token)
                    .await
                    .expect("the control: the code is stored and found");

                account.mfa.totp_token = Totp::Enabled {
                    secret: "secret".to_string(),
                };
                account.save(&harness.db).await.unwrap();
                assert!(
                    harness
                        .db
                        .fetch_account(&account.id)
                        .await
                        .unwrap()
                        .mfa
                        .is_active(),
                    "the control: the authenticator is stored"
                );

                if older_copy {
                    let answer = super::confirm_code(&harness.db, copy, &token).await;
                    assert!(
                        matches!(answer, Ok(v0::ResponseVerify::NoTicket)),
                        "expected `NoTicket`, got {:?}",
                        answer
                    );
                } else {
                    // The answer a confirmed move gets
                    assert_eq!(
                        verify_answer(&harness, &token).await,
                        (Status::Ok, "null".to_string())
                    );
                }

                assert_eq!(
                    take_tickets(&harness, &account.id).await,
                    0,
                    "older copy {}: a login ticket was made",
                    older_copy
                );
                assert!(matches!(
                    harness
                        .db
                        .fetch_account(&account.id)
                        .await
                        .unwrap()
                        .verification,
                    EmailVerification::Verified
                ));
            }
        })
    }

    /// No seam makes the removal fail in a test, so what happens then is
    /// pinned on the source instead.
    ///
    /// Fails if: the old sign-in state is removed before the token is
    /// spent, or on a move; its failure no longer ends the request (`?`)
    /// before a ticket is made; or a ticket is made anywhere else.
    #[test]
    fn a_failed_removal_hands_out_no_ticket() {
        let source = include_str!("verify_email.rs");
        let route = source
            .split("#[cfg(test)]")
            .next()
            .expect("the code above the tests");
        let code = without_whitespace(&without_comments(route));

        const FIRST_VERIFICATION: &str =
            "}else{if!db.confirm_email_verification(&account.id,code).await?\
             {returnErr(create_error!(InvalidToken));}\
             account.clear_sign_in_state(db).await?;\
             ifdb.fetch_account(&account.id).await?.mfa.is_active()\
             {v0::ResponseVerify::NoTicket}\
             else{letmutticket=MFATicket::new(account.id.to_string(),false);";

        assert_eq!(code.matches(FIRST_VERIFICATION).count(), 1);
        assert_eq!(code.matches("clear_sign_in_state(").count(), 1);
        assert_eq!(code.matches("MFATicket::new(").count(), 1);
        assert_eq!(code.matches("WithTicket{").count(), 1);
    }

    /// Fails if: a request that read the account before its move was
    /// confirmed writes that move a second time later. Here a second move
    /// has started since, which the late write would cancel.
    #[test]
    fn a_copy_read_before_the_move_was_confirmed_changes_nothing() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (mut mover, _, _) = harness.new_user().await;

            let first_token = TestHarness::rand_string();
            let first_email = format!("{}@stoat.chat", TestHarness::rand_string());
            mover.verification = EmailVerification::Moving {
                new_email: first_email.clone(),
                token: first_token.clone(),
                expiry: soon(),
            };
            mover.save(&harness.db).await.unwrap();

            // The copy a second request holds after its lookup
            let stale = harness
                .db
                .fetch_account_with_email_verification(&first_token)
                .await
                .expect("the control: the code is stored and found");

            // The first request confirms the move
            let (status, body) = verify_answer(&harness, &first_token).await;
            assert_eq!(status, Status::Ok, "{body}");

            // Then a second move starts
            let second_token = TestHarness::rand_string();
            let second_email = format!("{}@stoat.chat", TestHarness::rand_string());
            harness
                .db
                .set_email_verification(
                    &mover.id,
                    &EmailVerification::Moving {
                        new_email: second_email.clone(),
                        token: second_token.clone(),
                        expiry: soon(),
                    },
                )
                .await
                .unwrap();

            let late = super::confirm_code(&harness.db, stale, &first_token).await;
            assert!(
                matches!(
                    late.as_ref().map_err(|error| &error.error_type),
                    Err(ErrorType::InvalidToken)
                ),
                "expected `InvalidToken`, got {:?}",
                late
            );

            let after = harness.db.fetch_account(&mover.id).await.unwrap();
            assert_eq!(after.email, first_email, "the confirmed address stays");
            match after.verification {
                EmailVerification::Moving {
                    new_email, token, ..
                } => {
                    assert_eq!(new_email, second_email);
                    assert_eq!(token, second_token);
                }
                other => panic!("the second move was cancelled: {:?}", other),
            }
        })
    }
}
