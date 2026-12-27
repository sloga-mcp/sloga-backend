//! Generate a new secret for TOTP.
//! POST /mfa/totp
use revolt_database::{Database, Account, Totp};
use revolt_models::v0;
use revolt_result::{create_error, Result};
use rocket::serde::json::Json;
use rocket::State;
use rocket_empty::EmptyResponse;

/// # Enable TOTP 2FA
///
/// Generate a new secret for TOTP.
#[openapi(tag = "MFA")]
#[put("/totp", data = "<data>")]
pub async fn totp_enable(
    db: &State<Database>,
    mut account: Account,
    data: Json<v0::MFAResponse>,
) -> Result<EmptyResponse> {
    // Enable TOTP 2FA
    account.mfa.enable_totp(data.into_inner())?;

    // The secret the code was just checked against
    let Totp::Enabled { secret } = &account.mfa.totp_token else {
        return Err(create_error!(OperationFailed));
    };

    // Stored only while that secret is still the pending one: a setup that
    // was restarted or finished since the account was read is refused
    if !db.enable_totp(&account.id, secret).await? {
        return Err(create_error!(InvalidToken));
    }

    Ok(EmptyResponse)
}

#[cfg(test)]
mod tests {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{MFATicket, Totp};
    use revolt_result::ErrorType;
    use rocket::http::{ContentType, Header, Status};
    use rocket::serde::json::Json;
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
            .header(Header::new("X-Session-Token", session.token.clone()))
            .header(Header::new("X-MFA-Ticket", ticket.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Ok);

        let secret = res.into_json::<v0::ResponseTotpSecret>().await.unwrap().secret;

        let code = Totp::Enabled { secret }.generate_code().unwrap();

        let res = harness.client
            .put("/auth/mfa/totp")
            .header(Header::new("X-Session-Token", session.token))
            .header(ContentType::JSON)
            .body(json!({ "totp_code": code }).to_string())
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);

        let res = harness.client
            .post("/auth/session/login")
            .header(ContentType::JSON)
            .body(
                json!({
                    "email": account.email.clone(),
                    "password": "password_insecure"
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Ok);
        let response = res.into_json::<v0::ResponseLogin>().await.unwrap();

        if let v0::ResponseLogin::MFA { ticket, .. } = response {
            let res = harness.client
                .post("/auth/session/login")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "mfa_ticket": ticket,
                        "mfa_response": {
                            "totp_code": code
                        }
                    })
                    .to_string(),
                )
                .dispatch()
                .await;

            assert_eq!(res.status(), Status::Ok);
        } else {
            unreachable!("Did not receive MFA challenge!");
        }
    }

    /// Fails if: a copy of the account read before the setup was restarted
    /// can still switch TOTP on, or the route stores the secret from its own
    /// copy over the one the restart stored.
    #[test]
    fn a_replaced_secret_is_not_enabled() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (account, _, _) = harness.new_user().await;

            // A setup is started, and the copy is read
            let mut stale = account.clone();
            let old_secret = stale.mfa.generate_new_totp_secret().unwrap();
            assert!(harness
                .db
                .begin_totp_setup(&stale.id, &old_secret)
                .await
                .unwrap());

            // The setup is restarted after the copy was read
            let mut restarted = account.clone();
            let new_secret = restarted.mfa.generate_new_totp_secret().unwrap();
            assert_ne!(new_secret, old_secret);
            assert!(harness
                .db
                .begin_totp_setup(&stale.id, &new_secret)
                .await
                .unwrap());

            // A code that is right for the secret in the copy
            let totp_code = stale.mfa.totp_token.generate_code().unwrap();
            let refusal = super::totp_enable(
                rocket::State::from(&harness.db),
                stale.clone(),
                Json(v0::MFAResponse::Totp { totp_code }),
            )
            .await
            .err()
            .map(|error| error.error_type);
            assert!(
                matches!(refusal, Some(ErrorType::InvalidToken)),
                "expected `InvalidToken`, got {:?}",
                refusal
            );

            let stored = harness.db.fetch_account(&stale.id).await.unwrap();
            assert_eq!(
                stored.mfa.totp_token,
                Totp::Pending {
                    secret: new_secret.clone()
                }
            );

            // The control: a copy that is up to date enables it
            let totp_code = stored.mfa.totp_token.generate_code().unwrap();
            let answer = super::totp_enable(
                rocket::State::from(&harness.db),
                stored.clone(),
                Json(v0::MFAResponse::Totp { totp_code }),
            )
            .await;
            assert!(answer.is_ok(), "{:?}", answer.err());

            let stored = harness.db.fetch_account(&stale.id).await.unwrap();
            assert_eq!(stored.mfa.totp_token, Totp::Enabled { secret: new_secret });
        })
    }
}
