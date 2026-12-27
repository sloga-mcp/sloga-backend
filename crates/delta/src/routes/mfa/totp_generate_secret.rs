//! Generate a new secret for TOTP.
//! POST /mfa/totp
use revolt_result::{create_error, Result};
use revolt_models::v0;
use revolt_database::{Database, Account, ValidatedTicket};
use rocket::serde::json::Json;
use rocket::State;


/// # Generate TOTP Secret
///
/// Generate a new secret for TOTP.
#[openapi(tag = "MFA")]
#[post("/totp")]
pub async fn totp_generate_secret(
    db: &State<Database>,
    mut account: Account,
    _ticket: ValidatedTicket,
) -> Result<Json<v0::ResponseTotpSecret>> {
    // Generate a new secret
    let secret = account.mfa.generate_new_totp_secret()?;

    // Stored only while TOTP is not enabled. It may have been switched on
    // since the account was read, which gets the answer the check above gives
    if !db.begin_totp_setup(&account.id, &secret).await? {
        return Err(create_error!(OperationFailed));
    }

    // Send secret to user
    Ok(Json(v0::ResponseTotpSecret { secret }))
}

#[cfg(test)]
mod tests {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{MFATicket, Totp, ValidatedTicket};
    use revolt_result::ErrorType;
    use rocket::http::{Header, Status};
    use revolt_models::v0;

    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        let harness = TestHarness::new().await;
        let (account, session, _) = harness.new_user().await;

        let ticket = MFATicket::new(account.id.to_string(), true);
        ticket.save(&harness.db).await.unwrap();

        let res = harness.client
            .post("/auth/mfa/totp")
            .header(Header::new("X-Session-Token", session.token))
            .header(Header::new("X-MFA-Ticket", ticket.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Ok);

        let secret = res.into_json::<v0::ResponseTotpSecret>().await.unwrap().secret;

        let account = harness.db.fetch_account(&account.id).await.unwrap();
        assert_eq!(account.mfa.totp_token, Totp::Pending { secret });
    }

    /// Fails if: a copy of the account read while TOTP was off can put an
    /// enabled TOTP back to pending, which would switch the second factor
    /// off.
    #[test]
    fn enabled_totp_is_not_put_back_to_pending() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (stale, _, _) = harness.new_user().await;
            assert_eq!(stale.mfa.totp_token, Totp::Disabled);

            // TOTP is switched on after the copy was read
            let secret = "JBSWY3DPEHPK3PXP";
            assert!(harness
                .db
                .begin_totp_setup(&stale.id, secret)
                .await
                .unwrap());
            assert!(harness.db.enable_totp(&stale.id, secret).await.unwrap());
            let enabled = Totp::Enabled {
                secret: secret.to_string(),
            };

            let refusal = super::totp_generate_secret(
                rocket::State::from(&harness.db),
                stale.clone(),
                ValidatedTicket(MFATicket::new(stale.id.clone(), true)),
            )
            .await
            .err()
            .map(|error| error.error_type);
            assert!(
                matches!(refusal, Some(ErrorType::OperationFailed)),
                "expected `OperationFailed`, got {:?}",
                refusal
            );

            let stored = harness.db.fetch_account(&stale.id).await.unwrap();
            assert_eq!(stored.mfa.totp_token, enabled);

            // The control: a copy that is up to date gets the same answer
            let refusal = super::totp_generate_secret(
                rocket::State::from(&harness.db),
                stored.clone(),
                ValidatedTicket(MFATicket::new(stored.id.clone(), true)),
            )
            .await
            .err()
            .map(|error| error.error_type);
            assert!(
                matches!(refusal, Some(ErrorType::OperationFailed)),
                "expected `OperationFailed`, got {:?}",
                refusal
            );

            let stored = harness.db.fetch_account(&stale.id).await.unwrap();
            assert_eq!(stored.mfa.totp_token, enabled);
        })
    }
}
