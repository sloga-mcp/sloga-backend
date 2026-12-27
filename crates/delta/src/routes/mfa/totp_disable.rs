//! Disable TOTP 2FA.
//! DELETE /mfa/totp
use revolt_database::{Database, Account, ValidatedTicket};
use revolt_result::{create_error, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Disable TOTP 2FA
///
/// Disable TOTP 2FA for an account.
#[openapi(tag = "MFA")]
#[delete("/totp")]
pub async fn totp_disable(
    db: &State<Database>,
    account: Account,
    _ticket: ValidatedTicket,
) -> Result<EmptyResponse> {
    // Disable TOTP: remove it from the stored account and write nothing
    // else; no row means the account is gone
    if !db.disable_totp(&account.id).await? {
        return Err(create_error!(UnknownUser));
    }

    Ok(EmptyResponse)
}

#[cfg(test)]
mod tests {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{Account, MFATicket, Totp, ValidatedTicket};
    use revolt_result::ErrorType;
    use rocket::http::{Header, Status};

    /// A secret an authenticator app could hold
    const SECRET: &str = "JBSWY3DPEHPK3PXP";

    /// Switch TOTP on for a stored account
    async fn enable_totp(harness: &TestHarness, account_id: &str) {
        assert!(harness
            .db
            .begin_totp_setup(account_id, SECRET)
            .await
            .unwrap());
        assert!(harness.db.enable_totp(account_id, SECRET).await.unwrap());
    }

    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        let harness = TestHarness::new().await;
        let (account, session, _) = harness.new_user().await;
        enable_totp(&harness, &account.id).await;

        let ticket = MFATicket::new(account.id.clone(), true);
        ticket.save(&harness.db).await.unwrap();


        let res = harness.client
            .delete("/auth/mfa/totp")
            .header(Header::new("X-Session-Token", session.token.clone()))
            .header(Header::new("X-MFA-Ticket", ticket.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);

        let stored = harness.db.fetch_account(&account.id).await.unwrap();
        assert_eq!(stored.mfa.totp_token, Totp::Disabled);
    }

    /// Fails if: the route writes more of its copy of the account than the
    /// TOTP state (a copy read before a password change would put the old
    /// hash back), or stores anything for an account whose row is gone.
    #[test]
    fn only_totp_is_written() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (account, _, _) = harness.new_user().await;
            enable_totp(&harness, &account.id).await;
            let stale = harness.db.fetch_account(&account.id).await.unwrap();

            // The row changes after the copy was read
            assert!(harness
                .db
                .replace_account_password(&stale.id, &stale.password, "newer-hash")
                .await
                .unwrap());
            let codes = vec!["aaaaa-bbbbb".to_string()];
            assert!(harness
                .db
                .set_recovery_codes(&stale.id, &codes)
                .await
                .unwrap());

            let answer = super::totp_disable(
                rocket::State::from(&harness.db),
                stale.clone(),
                ValidatedTicket(MFATicket::new(stale.id.clone(), true)),
            )
            .await;
            assert!(answer.is_ok(), "{:?}", answer.err());

            let stored = harness.db.fetch_account(&stale.id).await.unwrap();
            assert_eq!(stored.mfa.totp_token, Totp::Disabled);
            assert_eq!(stored.password, "newer-hash");
            assert_eq!(stored.mfa.recovery_codes, codes);

            // A copy of an account that has no row
            let address = format!("{}@stoat.chat", TestHarness::rand_string());
            let gone = Account {
                id: TestHarness::rand_string(),
                email: address.clone(),
                email_normalised: address,
                ..stale.clone()
            };
            let refusal = super::totp_disable(
                rocket::State::from(&harness.db),
                gone.clone(),
                ValidatedTicket(MFATicket::new(gone.id.clone(), true)),
            )
            .await
            .err()
            .map(|error| error.error_type);
            assert!(
                matches!(refusal, Some(ErrorType::UnknownUser)),
                "expected `UnknownUser`, got {:?}",
                refusal
            );
            assert!(
                harness.db.fetch_account(&gone.id).await.is_err(),
                "no row may be created"
            );
        })
    }
}
