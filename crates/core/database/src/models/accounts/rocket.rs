use crate::{models::sessions::live_account, Account, Session};
use revolt_result::Error;
use rocket::{
    request::{FromRequest, Outcome},
    Request,
};

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Account {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // The `Session` guard goes first: it refuses a guest. The lookup it
        // ran has read the account already, so that copy is taken and the
        // account is not read a second time.
        match request.guard::<Session>().await {
            Outcome::Success(_) => live_account(request).await,
            Outcome::Forward(_) => unreachable!(),
            Outcome::Error(err) => Outcome::Error(err),
        }
    }
}
