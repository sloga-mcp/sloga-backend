use std::io::Cursor;

use rocket::{
    http::{ContentType, Status},
    response::{self, Responder},
    Request, Response,
};

use crate::{Error, ErrorType};

/// HTTP response builder for Error enum
impl<'r> Responder<'r, 'static> for Error {
    fn respond_to(self, _: &'r Request<'_>) -> response::Result<'static> {
        let status = match self.error_type {
            ErrorType::LabelMe => Status::InternalServerError,

            ErrorType::AlreadyOnboarded => Status::Forbidden,

            ErrorType::UnknownUser => Status::NotFound,
            ErrorType::InvalidUsername => Status::BadRequest,
            ErrorType::DisallowedName => Status::BadRequest,
            ErrorType::UsernameTaken => Status::Conflict,
            ErrorType::DiscriminatorChangeRatelimited => Status::TooManyRequests,
            ErrorType::AlreadyFriends => Status::Conflict,
            ErrorType::AlreadySentRequest => Status::Conflict,
            ErrorType::Blocked => Status::Conflict,
            ErrorType::BlockedByOther => Status::Forbidden,
            ErrorType::NotFriends => Status::Forbidden,
            ErrorType::DirectMessagesPaused => Status::Forbidden,
            ErrorType::ProfileIsPrivate => Status::Forbidden,
            ErrorType::TooManyPendingFriendRequests { .. } => Status::BadRequest,

            ErrorType::UnknownChannel => Status::NotFound,
            ErrorType::UnknownMessage => Status::NotFound,
            ErrorType::UnknownAttachment => Status::BadRequest,
            ErrorType::CannotDeleteMessage => Status::Forbidden,
            ErrorType::CannotEditMessage => Status::Forbidden,
            ErrorType::CannotJoinCall => Status::BadRequest,
            ErrorType::TooManyAttachments { .. } => Status::BadRequest,
            ErrorType::TooManyReplies { .. } => Status::BadRequest,
            ErrorType::EmptyMessage => Status::UnprocessableEntity,
            ErrorType::PayloadTooLarge => Status::UnprocessableEntity,
            ErrorType::CannotRemoveYourself => Status::BadRequest,
            ErrorType::GroupTooLarge { .. } => Status::Forbidden,
            ErrorType::AlreadyInGroup => Status::Conflict,
            ErrorType::NotInGroup => Status::NotFound,
            ErrorType::ThreadAlreadyExists => Status::Conflict,
            ErrorType::AlreadyPinned => Status::BadRequest,
            ErrorType::NotPinned => Status::BadRequest,
            ErrorType::InSlowmode { retry_after: _ } => Status::TooManyRequests,
            ErrorType::InvalidFlagValue => Status::BadRequest,

            ErrorType::CantCreateServers => Status::Forbidden,
            ErrorType::UnknownServer => Status::NotFound,
            ErrorType::InvalidRole => Status::NotFound,
            ErrorType::Banned => Status::Forbidden,
            ErrorType::AlreadyInServer => Status::Conflict,
            ErrorType::CannotTimeoutYourself => Status::BadRequest,
            ErrorType::ImportAlreadyInProgress => Status::Conflict,
            ErrorType::ImportSourceNotFound => Status::NotFound,
            ErrorType::ImportVerificationMissing => Status::Forbidden,
            ErrorType::ImportBotNotInServer => Status::NotFound,
            ErrorType::ImportUpstreamUnavailable => Status::ServiceUnavailable,
            ErrorType::ImportSourceUnavailable => Status::BadRequest,

            ErrorType::TooManyServers { .. } => Status::BadRequest,
            ErrorType::TooManyEmbeds { .. } => Status::BadRequest,
            ErrorType::TooManyEmoji { .. } => Status::BadRequest,
            ErrorType::TooManyStickers { .. } => Status::BadRequest,
            ErrorType::TooManySounds { .. } => Status::BadRequest,
            ErrorType::TooManyChannels { .. } => Status::BadRequest,
            ErrorType::TooManyRoles { .. } => Status::BadRequest,
            ErrorType::NotEnoughBoosts { .. } => Status::BadRequest,
            ErrorType::TooManyBoosts { .. } => Status::BadRequest,

            ErrorType::PerkRequired => Status::Forbidden,
            ErrorType::InvalidReferralCode => Status::BadRequest,
            ErrorType::InvalidClaim => Status::Conflict,

            ErrorType::ReachedMaximumBots => Status::BadRequest,
            ErrorType::IsBot => Status::BadRequest,
            ErrorType::IsNotBot => Status::BadRequest,
            ErrorType::BotIsPrivate => Status::Forbidden,
            ErrorType::TooManyCommands { .. } => Status::BadRequest,
            ErrorType::BotOffline => Status::BadRequest,
            ErrorType::InteractionExpired => Status::Gone,
            ErrorType::InteractionAlreadyResponded => Status::Conflict,
            ErrorType::PollClosed => Status::Gone,
            ErrorType::UnknownRaid => Status::BadRequest,
            ErrorType::UnknownEdition => Status::BadRequest,
            ErrorType::SoftResMixedEditions => Status::BadRequest,
            ErrorType::TooManySoftResRaids { .. } => Status::BadRequest,
            ErrorType::SoftResLocked => Status::Gone,
            ErrorType::SoftResInvalidItems => Status::BadRequest,
            ErrorType::SoftResClassRestricted => Status::BadRequest,
            ErrorType::SoftResItemCapReached => Status::Conflict,
            ErrorType::SoftResRecurringEvent => Status::BadRequest,
            ErrorType::SoftResEventAlreadyLinked => Status::Conflict,
            ErrorType::TooManyScheduledMessages { .. } => Status::BadRequest,
            ErrorType::NotAnAnnouncementChannel => Status::BadRequest,
            ErrorType::AlreadyCrossposted => Status::BadRequest,
            ErrorType::TooManyFollowers { .. } => Status::BadRequest,
            ErrorType::TooManyCrossposts { .. } => Status::TooManyRequests,

            ErrorType::CannotReportYourself => Status::BadRequest,

            ErrorType::MissingPermission { .. } => Status::Forbidden,
            ErrorType::MissingUserPermission { .. } => Status::Forbidden,
            ErrorType::NotElevated => Status::Forbidden,
            ErrorType::NotPrivileged => Status::Forbidden,
            ErrorType::CannotGiveMissingPermissions => Status::Forbidden,
            ErrorType::NotOwner => Status::Forbidden,
            ErrorType::IsElevated => Status::Forbidden,

            ErrorType::DatabaseError { .. } => Status::InternalServerError,
            ErrorType::InternalError => Status::InternalServerError,
            ErrorType::InvalidOperation => Status::BadRequest,
            ErrorType::InvalidCredentials => Status::Unauthorized,
            ErrorType::InvalidProperty => Status::BadRequest,
            ErrorType::InvalidSession => Status::Unauthorized,
            ErrorType::NotAuthenticated => Status::Unauthorized,
            ErrorType::DuplicateNonce => Status::Conflict,
            ErrorType::NotFound => Status::NotFound,
            ErrorType::NoEffect => Status::BadRequest,
            ErrorType::FailedValidation { .. } => Status::BadRequest,
            ErrorType::LiveKitUnavailable => Status::BadRequest,
            ErrorType::NotAVoiceChannel => Status::BadRequest,
            ErrorType::NotInVoiceChannel => Status::BadRequest,
            ErrorType::AlreadyConnected => Status::BadRequest,
            ErrorType::NotConnected => Status::BadRequest,
            ErrorType::UnknownNode => Status::BadRequest,
            ErrorType::CallEnded => Status::BadRequest,
            ErrorType::RemoteControlOfferPending => Status::Conflict,
            ErrorType::RemoteControlGrantActive => Status::Conflict,
            ErrorType::WatchSessionExists => Status::Conflict,
            ErrorType::NotWatchHost => Status::Forbidden,
            ErrorType::FeatureDisabled { .. } => Status::BadRequest,

            ErrorType::ProxyError => Status::BadRequest,
            ErrorType::FileTooSmall => Status::UnprocessableEntity,
            ErrorType::FileTooLarge { .. } => Status::UnprocessableEntity,
            ErrorType::FileTypeNotAllowed => Status::BadRequest,
            ErrorType::UploadSessionConflict => Status::Conflict,
            ErrorType::UploadIncomplete => Status::BadRequest,
            ErrorType::TooManyUploadSessions { .. } => Status::TooManyRequests,
            ErrorType::ImageProcessingFailed => Status::InternalServerError,
            ErrorType::NoEmbedData => Status::BadRequest,
            ErrorType::VosoUnavailable => Status::BadRequest,

            ErrorType::RenderFail => Status::InternalServerError,
            ErrorType::MissingHeaders => Status::BadRequest,
            ErrorType::CaptchaFailed => Status::BadRequest,
            ErrorType::BlockedByShield => Status::BadRequest,
            ErrorType::UnverifiedAccount => Status::Forbidden,
            ErrorType::EmailFailed => Status::InternalServerError,
            ErrorType::InvalidToken => Status::Unauthorized,
            ErrorType::MissingInvite => Status::BadRequest,
            ErrorType::InvalidInvite => Status::BadRequest,
            ErrorType::CompromisedPassword => Status::BadRequest,
            ErrorType::ShortPassword => Status::BadRequest,
            ErrorType::Blacklisted => {
                // Fail blacklisted email addresses.
                const RESP: &str = "{\"type\":\"DisallowedContactSupport\", \"note\":\"If you see this messages right here, you're probably doing something you shouldn't be.\"}";

                return Response::build()
                    .status(Status::Unauthorized)
                    .sized_body(RESP.len(), std::io::Cursor::new(RESP))
                    .ok();
            }
            ErrorType::LockedOut => Status::Forbidden,
            ErrorType::TotpAlreadyEnabled => Status::BadRequest,
            ErrorType::DisallowedMFAMethod => Status::BadRequest,
            ErrorType::OperationFailed => Status::InternalServerError,
            ErrorType::IncorrectData { .. } => Status::BadRequest,
            ErrorType::MlsCallFull { .. } => Status::Conflict,
            ErrorType::VideoCallFull { .. } => Status::Conflict,
            ErrorType::E2EEDeviceRemoved => Status::Forbidden,
            ErrorType::E2EEDeviceHeldElsewhere => Status::Forbidden,
            ErrorType::EncryptionRequired { .. } => Status::Forbidden,
            ErrorType::EmailRequired { .. } => Status::Forbidden,

            ErrorType::PaymentsDisabled => Status::BadRequest,
            ErrorType::CipherSalesClosed => Status::Forbidden,
            ErrorType::CipherSoldOut => Status::Conflict,
            ErrorType::CipherRegionUnavailable => Status::BadRequest,
            ErrorType::CipherTierInvalid => Status::BadRequest,
            ErrorType::PaymentPending => Status::Conflict,
            ErrorType::PaymentProviderError => Status::BadGateway,

            ErrorType::ProtectedChannelResecuring { .. } => Status::Conflict,
            ErrorType::NotSeated => Status::Forbidden,
            ErrorType::SeatCapReached { .. } => Status::BadRequest,
            ErrorType::DeviceCapReached { .. } => Status::BadRequest,
            ErrorType::ChannelProtected => Status::BadRequest,
            ErrorType::ProtectedFieldRefused { .. } => Status::BadRequest,
            ErrorType::SeatListNamesRemovedUsers { .. } => Status::BadRequest,
            ErrorType::RemovalReasonRequired => Status::BadRequest,
            ErrorType::ProtectedHandoverRequired { .. } => Status::BadRequest,
            ErrorType::ProtectHistoryMoved => Status::Conflict,
            ErrorType::HistoryLinkExists => Status::Conflict,
            ErrorType::ProtectedClientOutdated { .. } => Status::BadRequest,

            ErrorType::InsufficientProt { .. } => Status::Conflict,
            ErrorType::ProtDisabled => Status::BadRequest,
            ErrorType::ProtSalesClosed => Status::Forbidden,
            ErrorType::ProtPackInvalid => Status::BadRequest,
            ErrorType::ProtWalletCap { .. } => Status::Conflict,
            ErrorType::ProtHeldPurchase => Status::Forbidden,
            ErrorType::ProtTankFrozen => Status::Forbidden,
            ErrorType::ProtGoalClosed => Status::Conflict,
            ErrorType::ProtNotEligible => Status::Forbidden,
            ErrorType::ProtTierBelowSeats => Status::Conflict,
            ErrorType::ProtIdempotencyConflict => Status::Conflict,
            ErrorType::ProtReplicaSetRequired => Status::ServiceUnavailable,
            ErrorType::ProtRegionUnavailable => Status::BadRequest,
            ErrorType::ProtStoreClosed => Status::Forbidden,
            ErrorType::ProtStoreProductUnknown => Status::BadRequest,
            ErrorType::ProtStoreVerifyFailed => Status::BadRequest,
            ErrorType::ProtStoreUnavailable => Status::ServiceUnavailable,

            ErrorType::ProtectedStorageFull { .. } => Status::Conflict,
            ErrorType::ProtectedStorageShareFull { .. } => Status::Conflict,
            ErrorType::ProtectedBlobInvalid => Status::BadRequest,

            // Refusals of a caller whose session is still good: 403, never a
            // 401 (a 401 signs the client out)
            ErrorType::GuestsDisabled => Status::Forbidden,
            ErrorType::GuestNotAllowed => Status::Forbidden,
            ErrorType::GuestCallEncrypted => Status::Forbidden,
        };

        // The body no longer carries the location, so log it for server
        // errors
        if status.code >= 500 {
            log::warn!("{self}");
        }

        // Serialize the error data structure into JSON.
        let string = serde_json::to_string(&self).unwrap();

        // Build and send the request.
        Response::build()
            .sized_body(string.len(), Cursor::new(string))
            .header(ContentType::new("application", "json"))
            .status(status)
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use rocket::{
        http::{ContentType, Status},
        local::{asynchronous::Client as AsyncClient, blocking::Client},
        response::Responder,
    };

    use crate::{create_error, Error};

    /// Pins the import errors' statuses; `axum.rs` pins the same table
    #[test]
    fn import_error_statuses() {
        let client = Client::untracked(rocket::build()).unwrap();
        let request = client.get("/");

        let cases: [(Error, u16); 5] = [
            (create_error!(ImportSourceNotFound), 404),
            (create_error!(ImportVerificationMissing), 403),
            (create_error!(ImportBotNotInServer), 404),
            (create_error!(ImportUpstreamUnavailable), 503),
            (create_error!(ImportSourceUnavailable), 400),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            let response = error.respond_to(request.inner()).unwrap();
            assert_eq!(response.status().code, code, "{name}");
        }
    }

    /// Pins the payment errors' statuses; `axum.rs` pins the same table
    #[test]
    fn payment_error_statuses() {
        let client = Client::untracked(rocket::build()).unwrap();
        let request = client.get("/");

        let cases: [(Error, u16); 7] = [
            (create_error!(PaymentsDisabled), 400),
            (create_error!(CipherSalesClosed), 403),
            (create_error!(CipherSoldOut), 409),
            (create_error!(CipherRegionUnavailable), 400),
            (create_error!(CipherTierInvalid), 400),
            (create_error!(PaymentPending), 409),
            (create_error!(PaymentProviderError), 502),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            let response = error.respond_to(request.inner()).unwrap();
            assert_eq!(response.status().code, code, "{name}");
        }
    }

    /// A removed E2EE device is a 403 refusal of an authenticated caller,
    /// not a 401; `axum.rs` pins the same answer
    #[test]
    fn e2ee_device_removed_is_forbidden() {
        let client = Client::untracked(rocket::build()).unwrap();
        let request = client.get("/");
        let response = create_error!(E2EEDeviceRemoved)
            .respond_to(request.inner())
            .unwrap();
        assert_eq!(response.status(), Status::Forbidden);
    }

    /// A refused device removal is a 403 as well; `axum.rs` pins the same
    #[test]
    fn e2ee_device_held_elsewhere_is_forbidden() {
        let client = Client::untracked(rocket::build()).unwrap();
        let request = client.get("/");
        let response = create_error!(E2EEDeviceHeldElsewhere)
            .respond_to(request.inner())
            .unwrap();
        assert_eq!(response.status(), Status::Forbidden);
    }

    /// A refused unencrypted write is a 403 with the side in the body and
    /// nothing else; `axum.rs` pins the same answer
    #[rocket::async_test]
    async fn encryption_required_is_forbidden_with_side_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(EncryptionRequired {
            side: "sender".to_string(),
        })
        .respond_to(request.inner())
        .expect("error responder");

        assert_eq!(response.status(), Status::Forbidden);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({ "type": "EncryptionRequired", "side": "sender" })
        );
    }

    /// A refused email-less action is a 403 with the action in the body and
    /// nothing else; `axum.rs` pins the same answer
    #[rocket::async_test]
    async fn email_required_is_forbidden_with_action_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(EmailRequired {
            action: "join_server".to_string(),
        })
        .respond_to(request.inner())
        .expect("error responder");

        assert_eq!(response.status(), Status::Forbidden);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({ "type": "EmailRequired", "action": "join_server" })
        );
    }

    #[rocket::async_test]
    async fn device_cap_reached_is_bad_request_with_max_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(DeviceCapReached { max: 5 })
            .respond_to(request.inner())
            .expect("error responder");

        assert_eq!(response.status(), Status::BadRequest);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(body["type"], "DeviceCapReached");
        assert_eq!(body["max"], 5);

        let mut keys: Vec<&str> = body
            .as_object()
            .expect("JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        // The error's `location` stays out of the body
        assert_eq!(keys, ["max", "type"]);
    }

    /// C1 (W2 audit): 400, the removed user ids in `users`, nothing else in
    /// the body; `axum.rs` pins the same answer
    #[rocket::async_test]
    async fn seat_list_names_removed_users_is_bad_request_with_users_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(SeatListNamesRemovedUsers {
            users: vec!["01HZXBBBBBBBBBBBBBBBBBBBBB".to_string()],
        })
        .respond_to(request.inner())
        .expect("error responder");

        assert_eq!(response.status(), Status::BadRequest);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "SeatListNamesRemovedUsers",
                "users": ["01HZXBBBBBBBBBBBBBBBBBBBBB"],
            })
        );
    }

    /// Pins the Prot errors' statuses; `axum.rs` pins the same table
    #[test]
    fn prot_error_statuses() {
        let client = Client::untracked(rocket::build()).unwrap();
        let request = client.get("/");

        let cases: [(Error, u16); 13] = [
            (
                create_error!(InsufficientProt {
                    needed: 500,
                    available: 120,
                }),
                409,
            ),
            (create_error!(ProtDisabled), 400),
            (create_error!(ProtSalesClosed), 403),
            (create_error!(ProtPackInvalid), 400),
            (create_error!(ProtWalletCap { max: 100_000 }), 409),
            (create_error!(ProtHeldPurchase), 403),
            (create_error!(ProtTankFrozen), 403),
            (create_error!(ProtGoalClosed), 409),
            (create_error!(ProtNotEligible), 403),
            (create_error!(ProtTierBelowSeats), 409),
            (create_error!(ProtIdempotencyConflict), 409),
            (create_error!(ProtReplicaSetRequired), 503),
            (create_error!(ProtRegionUnavailable), 400),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            let response = error.respond_to(request.inner()).unwrap();
            assert_eq!(response.status().code, code, "{name}");
        }
    }

    /// Pins the Prot store errors' statuses; `axum.rs` pins the same table
    #[test]
    fn prot_store_error_statuses() {
        let client = Client::untracked(rocket::build()).unwrap();
        let request = client.get("/");

        let cases: [(Error, u16); 4] = [
            (create_error!(ProtStoreClosed), 403),
            (create_error!(ProtStoreProductUnknown), 400),
            (create_error!(ProtStoreVerifyFailed), 400),
            (create_error!(ProtStoreUnavailable), 503),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            let response = error.respond_to(request.inner()).unwrap();
            assert_eq!(response.status().code, code, "{name}");
        }
    }

    /// S2-D20: 400 and a body that is the type alone; `axum.rs` pins the
    /// same answer
    #[rocket::async_test]
    async fn removal_reason_required_is_bad_request_with_type_only_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(RemovalReasonRequired)
            .respond_to(request.inner())
            .expect("error responder");

        assert_eq!(response.status(), Status::BadRequest);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "RemovalReasonRequired" }));
    }

    /// S2-D25 [S2b]: 400, the channels in `channel_ids`, nothing else in the
    /// body; `axum.rs` pins the same answer
    #[rocket::async_test]
    async fn protected_handover_required_is_bad_request_with_channel_ids_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(ProtectedHandoverRequired {
            channel_ids: vec!["01HZXDDDDDDDDDDDDDDDDDDDDD".to_string()],
        })
        .respond_to(request.inner())
        .expect("error responder");

        assert_eq!(response.status(), Status::BadRequest);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "ProtectedHandoverRequired",
                "channel_ids": ["01HZXDDDDDDDDDDDDDDDDDDDDD"],
            })
        );
    }

    /// S4 (#274): 409 and a body that is the type alone; `axum.rs` pins the
    /// same answer
    #[rocket::async_test]
    async fn protect_history_moved_is_conflict_with_type_only_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(ProtectHistoryMoved)
            .respond_to(request.inner())
            .expect("error responder");

        assert_eq!(response.status(), Status::Conflict);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "ProtectHistoryMoved" }));
    }

    /// S4 (#274): 409 and a body that is the type alone; `axum.rs` pins the
    /// same answer
    #[rocket::async_test]
    async fn history_link_exists_is_conflict_with_type_only_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(HistoryLinkExists)
            .respond_to(request.inner())
            .expect("error responder");

        assert_eq!(response.status(), Status::Conflict);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "HistoryLinkExists" }));
    }

    /// S4 protocol floor: 400, the minimum in `min`, nothing else in the
    /// body; `axum.rs` pins the same answer
    #[rocket::async_test]
    async fn protected_client_outdated_is_bad_request_with_min_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(ProtectedClientOutdated { min: 2 })
            .respond_to(request.inner())
            .expect("error responder");

        assert_eq!(response.status(), Status::BadRequest);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({ "type": "ProtectedClientOutdated", "min": 2 })
        );
    }

    /// S3: a full channel is a 409 state refusal (a 413 reads as a body limit
    /// to proxies), `used` and `allowance` in the body and nothing else;
    /// `axum.rs` pins the same answer
    #[rocket::async_test]
    async fn protected_storage_full_is_conflict_with_counts_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(ProtectedStorageFull {
            used: 4_900_000_000,
            allowance: 5_000_000_000,
        })
        .respond_to(request.inner())
        .expect("error responder");

        assert_eq!(response.status(), Status::Conflict);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "ProtectedStorageFull",
                "used": 4_900_000_000_i64,
                "allowance": 5_000_000_000_i64,
            })
        );
    }

    /// S3: an uploader over their share is a 409 like a full channel, `used`
    /// and `max_share` in the body and nothing else; `axum.rs` pins the same
    /// answer
    #[rocket::async_test]
    async fn protected_storage_share_full_is_conflict_with_counts_in_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(ProtectedStorageShareFull {
            used: 4_400_000_000,
            max_share: 4_500_000_000,
        })
        .respond_to(request.inner())
        .expect("error responder");

        assert_eq!(response.status(), Status::Conflict);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "ProtectedStorageShareFull",
                "used": 4_400_000_000_i64,
                "max_share": 4_500_000_000_i64,
            })
        );
    }

    /// S3: 400 and a body that is the type alone; `axum.rs` pins the same
    /// answer
    #[rocket::async_test]
    async fn protected_blob_invalid_is_bad_request_with_type_only_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(ProtectedBlobInvalid)
            .respond_to(request.inner())
            .expect("error responder");

        assert_eq!(response.status(), Status::BadRequest);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "ProtectedBlobInvalid" }));
    }

    /// Pins the guest errors' statuses: each is a 403 refusal, never a 401
    /// (a 401 signs the client out); `axum.rs` pins the same table
    #[test]
    fn guest_error_statuses() {
        let client = Client::untracked(rocket::build()).unwrap();
        let request = client.get("/");

        let cases: [(Error, u16); 3] = [
            (create_error!(GuestsDisabled), 403),
            (create_error!(GuestNotAllowed), 403),
            (create_error!(GuestCallEncrypted), 403),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            let response = error.respond_to(request.inner()).unwrap();
            assert_eq!(response.status().code, code, "{name}");
        }
    }

    /// A refused guest gets a body that is the type alone; `axum.rs` pins
    /// the same answer
    #[rocket::async_test]
    async fn guest_not_allowed_is_forbidden_with_type_only_body() {
        let client = AsyncClient::untracked(rocket::build())
            .await
            .expect("local rocket client");
        let request = client.get("/");
        let mut response = crate::create_error!(GuestNotAllowed)
            .respond_to(request.inner())
            .expect("error responder");

        assert_eq!(response.status(), Status::Forbidden);
        assert_eq!(response.content_type(), Some(ContentType::JSON));

        let body = response.body_mut().to_string().await.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "GuestNotAllowed" }));
    }
}
