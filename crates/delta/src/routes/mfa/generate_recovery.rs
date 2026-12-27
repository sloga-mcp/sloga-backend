//! Re-generate recovery codes for an account.
//! PATCH /mfa/recovery
use revolt_database::{Account, ValidatedTicket, Database};
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;

/// # Generate Recovery Codes
///
/// Re-generate recovery codes for an account.
#[openapi(tag = "MFA")]
#[patch("/recovery")]
pub async fn generate_recovery(
    db: &State<Database>,
    mut account: Account,
    _ticket: ValidatedTicket,
) -> Result<Json<Vec<String>>> {
    // Generate new codes
    account.mfa.generate_recovery_codes();

    // Store the codes and nothing else; no row means the account is gone
    if !db
        .set_recovery_codes(&account.id, &account.mfa.recovery_codes)
        .await?
    {
        return Err(create_error!(UnknownUser));
    }

    // Return them to the user
    Ok(Json(account.mfa.recovery_codes))
}

#[cfg(test)]
mod tests {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{Account, MFATicket, Totp, ValidatedTicket};
    use revolt_result::ErrorType;
    use rocket::http::{ContentType, Header, Status};
    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        let harness = TestHarness::new().await;
        let (account, session, _) = harness.new_user().await;

        let ticket1 = MFATicket::new(account.id.to_string(), true);
        ticket1.save(&harness.db).await.unwrap();

        let ticket2 = MFATicket::new(account.id, true);
        ticket2.save(&harness.db).await.unwrap();

        let res = harness.client
            .patch("/auth/mfa/recovery")
            .header(Header::new("X-Session-Token", session.token.clone()))
            .header(Header::new("X-MFA-Ticket", ticket1.token))
            .header(ContentType::JSON)
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Ok);
        let codes = res.into_json::<Vec<String>>().await.expect("the new codes");

        let res = harness.client
            .post("/auth/mfa/recovery")
            .header(Header::new("X-Session-Token", session.token))
            .header(Header::new("X-MFA-Ticket", ticket2.token))
            .header(ContentType::JSON)
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Ok);
        let stored = res.into_json::<Vec<String>>().await.unwrap();
        assert_eq!(stored.len(), 10);
        assert_eq!(stored, codes, "the codes that were answered are the stored ones");
    }

    /// Fails if: the route writes more of its copy of the account than the
    /// new codes (a copy read before a password change or before TOTP was
    /// switched on would put the old values back), or stores anything for
    /// an account whose row is gone.
    #[test]
    fn only_the_codes_are_written() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (stale, _, _) = harness.new_user().await;

            // The row changes after the copy was read
            let secret = "JBSWY3DPEHPK3PXP";
            assert!(harness
                .db
                .replace_account_password(&stale.id, &stale.password, "newer-hash")
                .await
                .unwrap());
            assert!(harness
                .db
                .begin_totp_setup(&stale.id, secret)
                .await
                .unwrap());
            assert!(harness.db.enable_totp(&stale.id, secret).await.unwrap());

            let codes = super::generate_recovery(
                rocket::State::from(&harness.db),
                stale.clone(),
                ValidatedTicket(MFATicket::new(stale.id.clone(), true)),
            )
            .await
            .expect("the new codes")
            .into_inner();
            assert_eq!(codes.len(), 10);

            let stored = harness.db.fetch_account(&stale.id).await.unwrap();
            assert_eq!(stored.mfa.recovery_codes, codes);
            assert_eq!(stored.password, "newer-hash");
            assert_eq!(
                stored.mfa.totp_token,
                Totp::Enabled {
                    secret: secret.to_string()
                }
            );

            // A copy of an account that has no row
            let address = format!("{}@stoat.chat", TestHarness::rand_string());
            let gone = Account {
                id: TestHarness::rand_string(),
                email: address.clone(),
                email_normalised: address,
                ..stale.clone()
            };
            let refusal = super::generate_recovery(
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
