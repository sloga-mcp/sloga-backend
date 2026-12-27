use axum::{
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};

use crate::{Error, ErrorType};

/// HTTP response builder for Error enum
impl IntoResponse for Error {
    fn into_response(self) -> axum::response::Response {
        let status = match self.error_type {
            ErrorType::LabelMe => StatusCode::INTERNAL_SERVER_ERROR,

            ErrorType::AlreadyOnboarded => StatusCode::FORBIDDEN,

            ErrorType::UnknownUser => StatusCode::NOT_FOUND,
            ErrorType::InvalidUsername => StatusCode::BAD_REQUEST,
            ErrorType::DisallowedName => StatusCode::BAD_REQUEST,
            ErrorType::UsernameTaken => StatusCode::CONFLICT,
            ErrorType::DiscriminatorChangeRatelimited => StatusCode::TOO_MANY_REQUESTS,
            ErrorType::AlreadyFriends => StatusCode::CONFLICT,
            ErrorType::AlreadySentRequest => StatusCode::CONFLICT,
            ErrorType::Blocked => StatusCode::CONFLICT,
            ErrorType::BlockedByOther => StatusCode::FORBIDDEN,
            ErrorType::NotFriends => StatusCode::FORBIDDEN,
            ErrorType::DirectMessagesPaused => StatusCode::FORBIDDEN,
            ErrorType::ProfileIsPrivate => StatusCode::FORBIDDEN,
            ErrorType::TooManyPendingFriendRequests { .. } => StatusCode::BAD_REQUEST,

            ErrorType::UnknownChannel => StatusCode::NOT_FOUND,
            ErrorType::UnknownMessage => StatusCode::NOT_FOUND,
            ErrorType::UnknownAttachment => StatusCode::BAD_REQUEST,
            ErrorType::CannotDeleteMessage => StatusCode::FORBIDDEN,
            ErrorType::CannotEditMessage => StatusCode::FORBIDDEN,
            ErrorType::CannotJoinCall => StatusCode::BAD_REQUEST,
            ErrorType::TooManyAttachments { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyReplies { .. } => StatusCode::BAD_REQUEST,
            ErrorType::EmptyMessage => StatusCode::UNPROCESSABLE_ENTITY,
            ErrorType::PayloadTooLarge => StatusCode::UNPROCESSABLE_ENTITY,
            ErrorType::CannotRemoveYourself => StatusCode::BAD_REQUEST,
            ErrorType::GroupTooLarge { .. } => StatusCode::FORBIDDEN,
            ErrorType::AlreadyInGroup => StatusCode::CONFLICT,
            ErrorType::NotInGroup => StatusCode::NOT_FOUND,
            ErrorType::ThreadAlreadyExists => StatusCode::CONFLICT,
            ErrorType::AlreadyPinned => StatusCode::BAD_REQUEST,
            ErrorType::NotPinned => StatusCode::BAD_REQUEST,
            ErrorType::InSlowmode { retry_after: _ } => StatusCode::TOO_MANY_REQUESTS,

            ErrorType::CantCreateServers => StatusCode::FORBIDDEN,
            ErrorType::UnknownServer => StatusCode::NOT_FOUND,
            ErrorType::InvalidRole => StatusCode::NOT_FOUND,
            ErrorType::Banned => StatusCode::FORBIDDEN,
            ErrorType::AlreadyInServer => StatusCode::CONFLICT,
            ErrorType::CannotTimeoutYourself => StatusCode::BAD_REQUEST,
            ErrorType::ImportAlreadyInProgress => StatusCode::CONFLICT,
            ErrorType::ImportSourceNotFound => StatusCode::NOT_FOUND,
            ErrorType::ImportVerificationMissing => StatusCode::FORBIDDEN,
            ErrorType::ImportBotNotInServer => StatusCode::NOT_FOUND,
            ErrorType::ImportUpstreamUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            ErrorType::ImportSourceUnavailable => StatusCode::BAD_REQUEST,

            ErrorType::TooManyServers { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyEmbeds { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyEmoji { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyStickers { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManySounds { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyChannels { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyRoles { .. } => StatusCode::BAD_REQUEST,
            ErrorType::NotEnoughBoosts { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyBoosts { .. } => StatusCode::BAD_REQUEST,

            ErrorType::PerkRequired => StatusCode::FORBIDDEN,
            ErrorType::InvalidReferralCode => StatusCode::BAD_REQUEST,
            ErrorType::InvalidClaim => StatusCode::CONFLICT,

            ErrorType::ReachedMaximumBots => StatusCode::BAD_REQUEST,
            ErrorType::IsBot => StatusCode::BAD_REQUEST,
            ErrorType::IsNotBot => StatusCode::BAD_REQUEST,
            ErrorType::BotIsPrivate => StatusCode::FORBIDDEN,
            ErrorType::TooManyCommands { .. } => StatusCode::BAD_REQUEST,
            ErrorType::BotOffline => StatusCode::BAD_REQUEST,
            ErrorType::InteractionExpired => StatusCode::GONE,
            ErrorType::InteractionAlreadyResponded => StatusCode::CONFLICT,
            ErrorType::PollClosed => StatusCode::GONE,
            ErrorType::UnknownRaid => StatusCode::BAD_REQUEST,
            ErrorType::UnknownEdition => StatusCode::BAD_REQUEST,
            ErrorType::SoftResMixedEditions => StatusCode::BAD_REQUEST,
            ErrorType::TooManySoftResRaids { .. } => StatusCode::BAD_REQUEST,
            ErrorType::SoftResLocked => StatusCode::GONE,
            ErrorType::SoftResInvalidItems => StatusCode::BAD_REQUEST,
            ErrorType::SoftResClassRestricted => StatusCode::BAD_REQUEST,
            ErrorType::SoftResItemCapReached => StatusCode::CONFLICT,
            ErrorType::SoftResRecurringEvent => StatusCode::BAD_REQUEST,
            ErrorType::SoftResEventAlreadyLinked => StatusCode::CONFLICT,
            ErrorType::TooManyScheduledMessages { .. } => StatusCode::BAD_REQUEST,
            ErrorType::NotAnAnnouncementChannel => StatusCode::BAD_REQUEST,
            ErrorType::AlreadyCrossposted => StatusCode::BAD_REQUEST,
            ErrorType::TooManyFollowers { .. } => StatusCode::BAD_REQUEST,
            ErrorType::TooManyCrossposts { .. } => StatusCode::TOO_MANY_REQUESTS,

            ErrorType::CannotReportYourself => StatusCode::BAD_REQUEST,

            ErrorType::MissingPermission { .. } => StatusCode::FORBIDDEN,
            ErrorType::MissingUserPermission { .. } => StatusCode::FORBIDDEN,
            ErrorType::NotElevated => StatusCode::FORBIDDEN,
            ErrorType::NotPrivileged => StatusCode::FORBIDDEN,
            ErrorType::CannotGiveMissingPermissions => StatusCode::FORBIDDEN,
            ErrorType::NotOwner => StatusCode::FORBIDDEN,
            ErrorType::IsElevated => StatusCode::FORBIDDEN,

            ErrorType::DatabaseError { .. } => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorType::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorType::InvalidOperation => StatusCode::BAD_REQUEST,
            ErrorType::InvalidCredentials => StatusCode::UNAUTHORIZED,
            ErrorType::InvalidProperty => StatusCode::BAD_REQUEST,
            ErrorType::InvalidSession => StatusCode::UNAUTHORIZED,
            ErrorType::NotAuthenticated => StatusCode::UNAUTHORIZED,
            ErrorType::DuplicateNonce => StatusCode::CONFLICT,
            ErrorType::VosoUnavailable => StatusCode::BAD_REQUEST,
            ErrorType::NotFound => StatusCode::NOT_FOUND,
            ErrorType::NoEffect => StatusCode::BAD_REQUEST,
            ErrorType::FailedValidation { .. } => StatusCode::BAD_REQUEST,
            ErrorType::LiveKitUnavailable => StatusCode::BAD_REQUEST,
            ErrorType::NotConnected => StatusCode::BAD_REQUEST,
            ErrorType::NotAVoiceChannel => StatusCode::BAD_REQUEST,
            ErrorType::NotInVoiceChannel => StatusCode::BAD_REQUEST,
            ErrorType::AlreadyConnected => StatusCode::BAD_REQUEST,
            ErrorType::UnknownNode => StatusCode::BAD_REQUEST,
            ErrorType::CallEnded => StatusCode::BAD_REQUEST,
            ErrorType::VoiceCallActive => StatusCode::BAD_REQUEST,
            ErrorType::RemoteControlOfferPending => StatusCode::CONFLICT,
            ErrorType::RemoteControlGrantActive => StatusCode::CONFLICT,
            ErrorType::WatchSessionExists => StatusCode::CONFLICT,
            ErrorType::NotWatchHost => StatusCode::FORBIDDEN,
            ErrorType::InvalidFlagValue => StatusCode::BAD_REQUEST,
            ErrorType::FeatureDisabled { .. } => StatusCode::BAD_REQUEST,

            ErrorType::ProxyError => StatusCode::BAD_REQUEST,
            ErrorType::FileTooSmall => StatusCode::UNPROCESSABLE_ENTITY,
            ErrorType::FileTooLarge { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            ErrorType::FileTypeNotAllowed => StatusCode::BAD_REQUEST,
            ErrorType::UploadSessionConflict => StatusCode::CONFLICT,
            ErrorType::UploadIncomplete => StatusCode::BAD_REQUEST,
            ErrorType::TooManyUploadSessions { .. } => StatusCode::TOO_MANY_REQUESTS,
            ErrorType::ImageProcessingFailed => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorType::NoEmbedData => StatusCode::BAD_REQUEST,
            ErrorType::RenderFail => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorType::MissingHeaders => StatusCode::BAD_REQUEST,
            ErrorType::CaptchaFailed => StatusCode::BAD_REQUEST,
            ErrorType::BlockedByShield => StatusCode::BAD_REQUEST,
            ErrorType::UnverifiedAccount => StatusCode::FORBIDDEN,
            ErrorType::EmailFailed => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorType::InvalidToken => StatusCode::UNAUTHORIZED,
            ErrorType::MissingInvite => StatusCode::BAD_REQUEST,
            ErrorType::InvalidInvite => StatusCode::BAD_REQUEST,
            ErrorType::CompromisedPassword => StatusCode::BAD_REQUEST,
            ErrorType::ShortPassword => StatusCode::BAD_REQUEST,
            ErrorType::Blacklisted => {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::CONTENT_TYPE, "application/json")],
                    "{\"type\":\"DisallowedContactSupport\", \"note\":\"If you see this messages right here, you're probably doing something you shouldn't be.\"}"
                ).into_response()
            }
            ErrorType::LockedOut => StatusCode::FORBIDDEN,
            ErrorType::TotpAlreadyEnabled => StatusCode::BAD_REQUEST,
            ErrorType::DisallowedMFAMethod => StatusCode::BAD_REQUEST,
            ErrorType::OperationFailed => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorType::IncorrectData { .. } => StatusCode::BAD_REQUEST,
            ErrorType::MlsCallFull { .. } => StatusCode::CONFLICT,
            ErrorType::VideoCallFull { .. } => StatusCode::CONFLICT,
            ErrorType::E2EEDeviceRemoved => StatusCode::FORBIDDEN,
            ErrorType::E2EEDeviceHeldElsewhere => StatusCode::FORBIDDEN,
            ErrorType::EncryptionRequired { .. } => StatusCode::FORBIDDEN,
            ErrorType::EmailRequired { .. } => StatusCode::FORBIDDEN,

            ErrorType::PaymentsDisabled => StatusCode::BAD_REQUEST,
            ErrorType::CipherSalesClosed => StatusCode::FORBIDDEN,
            ErrorType::CipherSoldOut => StatusCode::CONFLICT,
            ErrorType::CipherRegionUnavailable => StatusCode::BAD_REQUEST,
            ErrorType::CipherTierInvalid => StatusCode::BAD_REQUEST,
            ErrorType::PaymentPending => StatusCode::CONFLICT,
            ErrorType::PaymentProviderError => StatusCode::BAD_GATEWAY,

            ErrorType::TvCodeInvalid => StatusCode::NOT_FOUND,
            ErrorType::TvTooManyAttempts { .. } => StatusCode::TOO_MANY_REQUESTS,
            ErrorType::TvLimitReached { .. } => StatusCode::FORBIDDEN,
            ErrorType::TvFull => StatusCode::CONFLICT,
            ErrorType::TvShareExists => StatusCode::CONFLICT,
            ErrorType::TvNoAccess => StatusCode::FORBIDDEN,
            ErrorType::TvReplaced => StatusCode::GONE,

            ErrorType::ProtectedChannelResecuring { .. } => StatusCode::CONFLICT,
            ErrorType::NotSeated => StatusCode::FORBIDDEN,
            ErrorType::SeatCapReached { .. } => StatusCode::BAD_REQUEST,
            ErrorType::DeviceCapReached { .. } => StatusCode::BAD_REQUEST,
            ErrorType::ChannelProtected => StatusCode::BAD_REQUEST,
            ErrorType::ProtectedFieldRefused { .. } => StatusCode::BAD_REQUEST,
            ErrorType::SeatListNamesRemovedUsers { .. } => StatusCode::BAD_REQUEST,
            ErrorType::RemovalReasonRequired => StatusCode::BAD_REQUEST,
            ErrorType::ProtectedHandoverRequired { .. } => StatusCode::BAD_REQUEST,
            ErrorType::ProtectHistoryMoved => StatusCode::CONFLICT,
            ErrorType::HistoryLinkExists => StatusCode::CONFLICT,
            ErrorType::ProtectedClientOutdated { .. } => StatusCode::BAD_REQUEST,

            ErrorType::InsufficientProt { .. } => StatusCode::CONFLICT,
            ErrorType::ProtDisabled => StatusCode::BAD_REQUEST,
            ErrorType::ProtSalesClosed => StatusCode::FORBIDDEN,
            ErrorType::ProtPackInvalid => StatusCode::BAD_REQUEST,
            ErrorType::ProtWalletCap { .. } => StatusCode::CONFLICT,
            ErrorType::ProtHeldPurchase => StatusCode::FORBIDDEN,
            ErrorType::ProtTankFrozen => StatusCode::FORBIDDEN,
            ErrorType::ProtGoalClosed => StatusCode::CONFLICT,
            ErrorType::ProtChannelHasThreads => StatusCode::BAD_REQUEST,
            ErrorType::ProtNotEligible => StatusCode::FORBIDDEN,
            ErrorType::ProtTierBelowSeats => StatusCode::CONFLICT,
            ErrorType::ProtIdempotencyConflict => StatusCode::CONFLICT,
            ErrorType::ProtReplicaSetRequired => StatusCode::SERVICE_UNAVAILABLE,
            ErrorType::ProtRegionUnavailable => StatusCode::BAD_REQUEST,
            ErrorType::ProtStoreClosed => StatusCode::FORBIDDEN,
            ErrorType::ProtStoreProductUnknown => StatusCode::BAD_REQUEST,
            ErrorType::ProtStoreVerifyFailed => StatusCode::BAD_REQUEST,
            ErrorType::ProtStoreUnavailable => StatusCode::SERVICE_UNAVAILABLE,

            ErrorType::ProtectedStorageFull { .. } => StatusCode::CONFLICT,
            ErrorType::ProtectedStorageShareFull { .. } => StatusCode::CONFLICT,
            ErrorType::ProtectedBlobInvalid => StatusCode::BAD_REQUEST,

            // Refusals of a caller whose session is still good: 403, never a
            // 401 (a 401 signs the client out)
            ErrorType::GuestsDisabled => StatusCode::FORBIDDEN,
            ErrorType::GuestNotAllowed => StatusCode::FORBIDDEN,
            ErrorType::GuestCallEncrypted => StatusCode::FORBIDDEN,
            // A wrong code is a bad request, never a 401: the guest's
            // session is still good
            ErrorType::InvalidCode => StatusCode::BAD_REQUEST,
            ErrorType::GuestLimitReached => StatusCode::TOO_MANY_REQUESTS,
        };

        // The body no longer carries the location, so log it for server
        // errors
        if status.is_server_error() {
            log::warn!("{self}");
        }

        (status, Json(&self)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use axum::{
        http::{header, StatusCode},
        response::IntoResponse,
    };

    use crate::{create_error, Error};

    /// Pins the import errors' statuses; `rocket.rs` pins the same table
    #[test]
    fn import_error_statuses() {
        let cases: [(Error, u16); 5] = [
            (create_error!(ImportSourceNotFound), 404),
            (create_error!(ImportVerificationMissing), 403),
            (create_error!(ImportBotNotInServer), 404),
            (create_error!(ImportUpstreamUnavailable), 503),
            (create_error!(ImportSourceUnavailable), 400),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            assert_eq!(error.into_response().status().as_u16(), code, "{name}");
        }
    }

    /// Pins the Sloga TV errors' statuses; `rocket.rs` pins the same table
    #[test]
    fn tv_error_statuses() {
        let cases: [(Error, u16); 7] = [
            (create_error!(TvCodeInvalid), 404),
            (create_error!(TvTooManyAttempts { retry_after: 600 }), 429),
            (create_error!(TvLimitReached { max: 1 }), 403),
            (create_error!(TvFull), 409),
            (create_error!(TvShareExists), 409),
            (create_error!(TvNoAccess), 403),
            (create_error!(TvReplaced), 410),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            assert_eq!(error.into_response().status().as_u16(), code, "{name}");
        }
    }

    /// Pins the payment errors' statuses; `rocket.rs` pins the same table
    #[test]
    fn payment_error_statuses() {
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
            assert_eq!(error.into_response().status().as_u16(), code, "{name}");
        }
    }

    /// A removed E2EE device is a 403 refusal of an authenticated caller,
    /// not a 401; `rocket.rs` pins the same answer
    #[test]
    fn e2ee_device_removed_is_forbidden() {
        assert_eq!(
            create_error!(E2EEDeviceRemoved).into_response().status(),
            StatusCode::FORBIDDEN
        );
    }

    /// A refused device removal is a 403 as well; `rocket.rs` pins the same
    #[test]
    fn e2ee_device_held_elsewhere_is_forbidden() {
        assert_eq!(
            create_error!(E2EEDeviceHeldElsewhere).into_response().status(),
            StatusCode::FORBIDDEN
        );
    }

    /// Polls a future that must already be complete: an error response body
    /// is held in memory, so collecting it never waits
    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("in-memory response body was not ready"),
        }
    }

    /// A refused unencrypted write is a 403 with the side in the body and
    /// nothing else; `rocket.rs` pins the same answer
    #[test]
    fn encryption_required_is_forbidden_with_side_in_body() {
        let response = crate::create_error!(EncryptionRequired {
            side: "sender".to_string(),
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({ "type": "EncryptionRequired", "side": "sender" })
        );
    }

    /// A refused email-less action is a 403 with the action in the body and
    /// nothing else; `rocket.rs` pins the same answer
    #[test]
    fn email_required_is_forbidden_with_action_in_body() {
        let response = crate::create_error!(EmailRequired {
            action: "join_server".to_string(),
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({ "type": "EmailRequired", "action": "join_server" })
        );
    }

    #[test]
    fn device_cap_reached_is_bad_request_with_max_in_body() {
        let response = crate::create_error!(DeviceCapReached { max: 5 }).into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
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
    /// the body; `rocket.rs` pins the same answer
    #[test]
    fn seat_list_names_removed_users_is_bad_request_with_users_in_body() {
        let response = crate::create_error!(SeatListNamesRemovedUsers {
            users: vec!["01HZXBBBBBBBBBBBBBBBBBBBBB".to_string()],
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "SeatListNamesRemovedUsers",
                "users": ["01HZXBBBBBBBBBBBBBBBBBBBBB"],
            })
        );
    }

    /// Pins the Prot errors' statuses; `rocket.rs` pins the same table
    #[test]
    fn prot_error_statuses() {
        let cases: [(Error, u16); 14] = [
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
            (create_error!(ProtChannelHasThreads), 400),
            (create_error!(ProtNotEligible), 403),
            (create_error!(ProtTierBelowSeats), 409),
            (create_error!(ProtIdempotencyConflict), 409),
            (create_error!(ProtReplicaSetRequired), 503),
            (create_error!(ProtRegionUnavailable), 400),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            assert_eq!(error.into_response().status().as_u16(), code, "{name}");
        }
    }

    /// Pins the Prot store errors' statuses; `rocket.rs` pins the same table
    #[test]
    fn prot_store_error_statuses() {
        let cases: [(Error, u16); 4] = [
            (create_error!(ProtStoreClosed), 403),
            (create_error!(ProtStoreProductUnknown), 400),
            (create_error!(ProtStoreVerifyFailed), 400),
            (create_error!(ProtStoreUnavailable), 503),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            assert_eq!(error.into_response().status().as_u16(), code, "{name}");
        }
    }

    /// S2-D20: 400 and a body that is the type alone; `rocket.rs` pins the
    /// same answer
    #[test]
    fn removal_reason_required_is_bad_request_with_type_only_body() {
        let response = crate::create_error!(RemovalReasonRequired).into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "RemovalReasonRequired" }));
    }

    /// S2-D25 [S2b]: 400, the channels in `channel_ids`, nothing else in the
    /// body; `rocket.rs` pins the same answer
    #[test]
    fn protected_handover_required_is_bad_request_with_channel_ids_in_body() {
        let response = crate::create_error!(ProtectedHandoverRequired {
            channel_ids: vec!["01HZXDDDDDDDDDDDDDDDDDDDDD".to_string()],
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "ProtectedHandoverRequired",
                "channel_ids": ["01HZXDDDDDDDDDDDDDDDDDDDDD"],
            })
        );
    }

    /// S4 (#274): 409 and a body that is the type alone; `rocket.rs` pins
    /// the same answer
    #[test]
    fn protect_history_moved_is_conflict_with_type_only_body() {
        let response = crate::create_error!(ProtectHistoryMoved).into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "ProtectHistoryMoved" }));
    }

    /// S4 (#274): 409 and a body that is the type alone; `rocket.rs` pins
    /// the same answer
    #[test]
    fn history_link_exists_is_conflict_with_type_only_body() {
        let response = crate::create_error!(HistoryLinkExists).into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "HistoryLinkExists" }));
    }

    /// S4 protocol floor: 400, the minimum in `min`, nothing else in the
    /// body; `rocket.rs` pins the same answer
    #[test]
    fn protected_client_outdated_is_bad_request_with_min_in_body() {
        let response = crate::create_error!(ProtectedClientOutdated { min: 2 }).into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({ "type": "ProtectedClientOutdated", "min": 2 })
        );
    }

    /// S3: a full channel is a 409 state refusal (a 413 reads as a body limit
    /// to proxies), `used` and `allowance` in the body and nothing else;
    /// `rocket.rs` pins the same answer
    #[test]
    fn protected_storage_full_is_conflict_with_counts_in_body() {
        let response = crate::create_error!(ProtectedStorageFull {
            used: 4_900_000_000,
            allowance: 5_000_000_000,
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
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
    /// and `max_share` in the body and nothing else; `rocket.rs` pins the same
    /// answer
    #[test]
    fn protected_storage_share_full_is_conflict_with_counts_in_body() {
        let response = crate::create_error!(ProtectedStorageShareFull {
            used: 4_400_000_000,
            max_share: 4_500_000_000,
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "ProtectedStorageShareFull",
                "used": 4_400_000_000_i64,
                "max_share": 4_500_000_000_i64,
            })
        );
    }

    /// S3: 400 and a body that is the type alone; `rocket.rs` pins the same
    /// answer
    #[test]
    fn protected_blob_invalid_is_bad_request_with_type_only_body() {
        let response = crate::create_error!(ProtectedBlobInvalid).into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "ProtectedBlobInvalid" }));
    }

    /// A mode change refused over a live call is a 400 and a body that is
    /// the type alone; `rocket.rs` pins the same answer
    #[test]
    fn voice_call_active_is_bad_request_with_type_only_body() {
        let response = crate::create_error!(VoiceCallActive).into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        assert_eq!(&body[..], &br#"{"type":"VoiceCallActive"}"#[..]);
    }

    /// Pins the guest errors' statuses: each is a 403 refusal, never a 401
    /// (a 401 signs the client out); `rocket.rs` pins the same table
    #[test]
    fn guest_error_statuses() {
        let cases: [(Error, u16); 3] = [
            (create_error!(GuestsDisabled), 403),
            (create_error!(GuestNotAllowed), 403),
            (create_error!(GuestCallEncrypted), 403),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            assert_eq!(error.into_response().status().as_u16(), code, "{name}");
        }
    }

    /// A refused guest gets a body that is the type alone; `rocket.rs` pins
    /// the same answer
    #[test]
    fn guest_not_allowed_is_forbidden_with_type_only_body() {
        let response = crate::create_error!(GuestNotAllowed).into_response();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.as_bytes()),
            Some(&b"application/json"[..])
        );

        let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(body, serde_json::json!({ "type": "GuestNotAllowed" }));
    }

    /// A wrong upgrade code is a 400 and a reached guest cap is a 429.
    /// Neither is a 401 (a 401 signs the client out); `rocket.rs` pins the
    /// same table
    #[test]
    fn guest_lifecycle_error_statuses() {
        let cases: [(Error, u16); 2] = [
            (create_error!(InvalidCode), 400),
            (create_error!(GuestLimitReached), 429),
        ];

        for (error, code) in cases {
            let name = format!("{:?}", error.error_type);
            assert_eq!(error.into_response().status().as_u16(), code, "{name}");
        }
    }

    /// Both bodies are the type alone; `rocket.rs` pins the same answer
    #[test]
    fn guest_lifecycle_errors_have_type_only_bodies() {
        for (error, name) in [
            (create_error!(InvalidCode), "InvalidCode"),
            (create_error!(GuestLimitReached), "GuestLimitReached"),
        ] {
            let response = error.into_response();
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .map(|value| value.as_bytes()),
                Some(&b"application/json"[..]),
                "{name}"
            );

            let body = ready(axum::body::to_bytes(response.into_body(), usize::MAX)).expect("body");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
            assert_eq!(body, serde_json::json!({ "type": name }));
        }
    }
}
