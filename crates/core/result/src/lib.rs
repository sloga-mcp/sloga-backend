use std::fmt::Display;
use std::panic::Location;

#[cfg(feature = "serde")]
#[macro_use]
extern crate serde;

#[cfg(feature = "schemas")]
#[macro_use]
extern crate schemars;

#[cfg(feature = "utoipa")]
#[macro_use]
extern crate utoipa;

#[cfg(feature = "rocket")]
pub mod rocket;

#[cfg(feature = "rocket")]
pub use crate::rocket::{guard_gone_catcher, guard_refusal_catcher, note_guard_refusal};

#[cfg(feature = "axum")]
pub mod axum;

#[cfg(feature = "okapi")]
pub mod okapi;

/// Result type with custom Error
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Error information
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[derive(Debug, Clone)]
pub struct Error {
    /// Type of error and additional information
    #[cfg_attr(feature = "serde", serde(flatten))]
    pub error_type: ErrorType,

    /// Where this error occurred
    ///
    /// Never sent to clients (it names source files and lines); kept for
    /// `Display`, so server logs still carry it
    #[cfg_attr(feature = "serde", serde(skip_serializing, default))]
    pub location: String,
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} occurred in {}", self.error_type, self.location)
    }
}

impl std::error::Error for Error {}

/// Possible error types
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "type"))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[derive(Debug, Clone)]
pub enum ErrorType {
    /// This error was not labeled :(
    LabelMe,

    // ? Onboarding related errors
    AlreadyOnboarded,

    // ? User related errors
    UsernameTaken,
    InvalidUsername,
    /// A display name or server nickname contains something we don't allow
    /// people to be called on the platform
    DisallowedName,
    DiscriminatorChangeRatelimited,
    UnknownUser,
    AlreadyFriends,
    AlreadySentRequest,
    Blocked,
    BlockedByOther,
    NotFriends,
    /// This account's ability to message non-friends is paused pending staff
    /// review (automated spam detection)
    DirectMessagesPaused,
    /// The user limits their profile to friends only
    ProfileIsPrivate,
    TooManyPendingFriendRequests {
        max: usize,
    },

    // ? Channel related errors
    UnknownChannel,
    UnknownAttachment,
    UnknownMessage,
    CannotDeleteMessage,
    CannotEditMessage,
    CannotJoinCall,
    TooManyAttachments {
        max: usize,
    },
    TooManyEmbeds {
        max: usize,
    },
    TooManyReplies {
        max: usize,
    },
    TooManyChannels {
        max: usize,
    },
    EmptyMessage,
    PayloadTooLarge,
    CannotRemoveYourself,
    GroupTooLarge {
        max: usize,
    },
    AlreadyInGroup,
    NotInGroup,
    ThreadAlreadyExists,
    AlreadyPinned,
    NotPinned,
    InSlowmode {
        retry_after: u64,
    },

    // ? Server related errors
    CantCreateServers,
    UnknownServer,
    InvalidRole,
    Banned,
    TooManyServers {
        max: usize,
    },
    /// A server import is already queued or running for this user
    ImportAlreadyInProgress,
    /// The server, space or invite named as the import source does not exist
    /// on the source platform
    ImportSourceNotFound,
    /// The caller has not proven they own the source server (no accepted
    /// challenge code was found on it)
    ImportVerificationMissing,
    /// The import bot cannot see the source server (it has not been added,
    /// or was removed)
    ImportBotNotInServer,
    /// The source platform failed, timed out or rate limited the request;
    /// retry later
    ImportUpstreamUnavailable,
    /// Importing from this source is turned off or not configured on this
    /// instance
    ImportSourceUnavailable,
    TooManyEmoji {
        max: usize,
    },
    TooManyStickers {
        max: usize,
    },
    TooManySounds {
        max: usize,
    },
    TooManyRoles {
        max: usize,
    },
    AlreadyInServer,
    CannotTimeoutYourself,

    // ? Server boost errors
    /// The caller does not have enough unallocated boost slots
    NotEnoughBoosts {
        available: usize,
    },
    /// The caller is at the per-user-per-server boost cap
    TooManyBoosts {
        max: usize,
    },

    // ? Referral and supporter perk errors
    /// The caller does not hold the perk this change needs (for example a
    /// name style part they have not unlocked)
    PerkRequired,
    /// The referral code is unknown, malformed or cannot be used by this
    /// account
    InvalidReferralCode,
    /// The donation cannot be claimed in its current state (already claimed,
    /// under review or otherwise not open to a claim)
    InvalidClaim,

    // ? Bot related errors
    ReachedMaximumBots,
    IsBot,
    IsNotBot,
    BotIsPrivate,
    TooManyCommands {
        max: usize,
    },
    BotOffline,
    InteractionExpired,
    InteractionAlreadyResponded,

    // ? Poll errors
    PollClosed,

    // ? Soft-reserve errors
    /// Raid id not present in the static loot catalog
    UnknownRaid,
    /// Edition id not present in the static loot catalog
    UnknownEdition,
    /// A sheet's raids must all belong to its declared edition
    SoftResMixedEditions,
    /// More raids on one sheet than allowed
    TooManySoftResRaids {
        max: usize,
    },
    /// The sheet is locked — reserves can no longer change
    SoftResLocked,
    /// One or more item ids are not reservable on this sheet (not in the
    /// sheet's raids, hard-reserved, or duplicated when not allowed)
    SoftResInvalidItems,
    /// The sheet restricts reserves to classes that can use the item
    SoftResClassRestricted,
    /// The per-item reserve cap has been reached for an item
    SoftResItemCapReached,
    /// Recurring events cannot be linked to a sheet (v1)
    SoftResRecurringEvent,
    /// The event already has a linked sheet (one sheet per event)
    SoftResEventAlreadyLinked,

    // ? Scheduled message errors
    TooManyScheduledMessages {
        max: usize,
    },

    // ? Announcement channel / follow errors
    /// The source channel is not an announcement channel (cannot be
    /// followed or published from).
    NotAnAnnouncementChannel,
    /// This message has already been published (or is itself a delivered
    /// crosspost copy) — it cannot be crossposted again.
    AlreadyCrossposted,
    /// The source announcement channel is at its follower ceiling.
    TooManyFollowers {
        max: usize,
    },
    /// The source announcement channel has hit its hourly publish cap.
    TooManyCrossposts {
        max: usize,
    },

    // ? User safety related errors
    CannotReportYourself,

    // ? Permission errors
    MissingPermission {
        permission: String,
    },
    MissingUserPermission {
        permission: String,
    },
    NotElevated,
    NotPrivileged,
    CannotGiveMissingPermissions,
    NotOwner,
    IsElevated,

    // ? General errors
    DatabaseError {
        operation: String,
        collection: String,
    },
    InternalError,
    InvalidOperation,
    InvalidCredentials,
    InvalidProperty,
    InvalidSession,
    InvalidFlagValue,
    NotAuthenticated,
    DuplicateNonce,
    NotFound,
    NoEffect,
    FailedValidation {
        error: String,
    },
    OperationFailed,
    IncorrectData {
        with: String,
    },

    // ? Voice errors
    LiveKitUnavailable,
    NotAVoiceChannel,
    NotInVoiceChannel,
    AlreadyConnected,
    NotConnected,
    UnknownNode,
    /// An Answer reached a direct message or group call that nobody is in
    /// any more; the client shows "Call ended" instead of starting a new
    /// call
    CallEnded,
    /// A call is in progress in this voice channel, so its call encryption
    /// setting cannot change without ending the call
    VoiceCallActive,
    // ? Remote control errors
    /// The sharer already has a pending control offer in this channel — a
    /// second offer must not silently overwrite the first while the target's
    /// dialog is open (remote-control plan §1)
    RemoteControlOfferPending,
    /// A party already holds an active control grant (at most one grant per
    /// sharer per channel, and at most one per controller across channels)
    RemoteControlGrantActive,
    // ? Watch-together errors
    /// This voice channel already has a watch-together session (one per
    /// channel; end it or let the host swap the item)
    WatchSessionExists,
    /// Only the session host (or a channel manager) may drive playback
    NotWatchHost,
    // ? Micro-service errors
    ProxyError,
    FileTooSmall,
    FileTooLarge {
        max: usize,
    },
    FileTypeNotAllowed,
    // ? Chunked upload errors
    /// Another request holds this part / the session state forbids this
    /// operation right now (retry after a status GET)
    UploadSessionConflict,
    ///  called before every part was recorded
    UploadIncomplete,
    /// Per-user cap on concurrently open upload sessions
    TooManyUploadSessions {
        max: usize,
    },
    ImageProcessingFailed,
    NoEmbedData,

    // ? Legacy errors
    VosoUnavailable,

    // ? Feature flag disabled in the config
    FeatureDisabled {
        feature: String,
    },

    // ? Authentication
    RenderFail,
    MissingHeaders,
    CaptchaFailed,
    BlockedByShield,
    UnverifiedAccount,
    EmailFailed,
    InvalidToken,
    MissingInvite,
    InvalidInvite,

    CompromisedPassword,
    ShortPassword,
    Blacklisted,
    LockedOut,

    TotpAlreadyEnabled,
    DisallowedMFAMethod,

    // ? Media E2EE (MLS) errors
    /// The call's MLS group is at the roster ceiling — a NEW member cannot
    /// join encrypted (the call stays E2EE; plan A3). Rejoins of existing
    /// members are exempt.
    MlsCallFull {
        max: usize,
    },

    /// A video call is at the video-participant ceiling
    /// (`MAX_VIDEO_PARTICIPANTS`) — a NEW member cannot join a video-active
    /// call, or a member cannot enable video, once the cap is reached. Product
    /// gate (all calls; plan D12 / A3(b)), independent of E2EE. Self-reconnect
    /// and existing members are exempt.
    VideoCallFull {
        max: usize,
    },

    // ? E2EE device errors
    /// The E2EE device id was removed from the account (`DELETE
    /// /e2ee/keys/{device}`) and can never be published again; the install
    /// sets up a new device instead (multi-device plan D8)
    E2EEDeviceRemoved,
    /// `DELETE /e2ee/keys/{device}` refused: another session is live on the
    /// device, or this session cannot show it is the device or another of
    /// the account's devices. Nothing was removed
    E2EEDeviceHeldElsewhere,
    /// An unencrypted write was refused because one side of the conversation
    /// takes encrypted messages only. `side` is one of `sender`,
    /// `recipient`, `group`, `member`.
    EncryptionRequired {
        side: String,
    },

    // ? Account email errors
    /// The action needs an account with a confirmed email, and this account
    /// has none. `action` is one of `join_server` (the welcome server) or
    /// `friend_request_note` (a note on a request to a stranger, from a new
    /// account).
    EmailRequired {
        action: String,
    },

    // ? Payment and Cipher errors
    /// Payments are switched off in the config (`[features.payments]`)
    PaymentsDisabled,
    /// Cipher sales are not open (not opened yet, or past the close date)
    CipherSalesClosed,
    /// Every Cipher number has been claimed
    CipherSoldOut,
    /// Cipher is not sold in the caller's country
    /// (`[features.payments] cipher_blocked_countries`)
    CipherRegionUnavailable,
    /// The requested Cipher tier is not valid for this purchase (for example
    /// not an upgrade from the tier already held)
    CipherTierInvalid,
    /// The caller already has a checkout in progress
    PaymentPending,
    /// The payment provider failed or returned an unusable response
    PaymentProviderError,

    // ? Sloga TV errors
    /// The pairing code is wrong, expired or was already answered
    TvCodeInvalid,
    /// Too many codes or sign-ins were tried; `retry_after` is in
    /// seconds
    TvTooManyAttempts {
        retry_after: u64,
    },
    /// The account is at one of its Sloga TV limits
    TvLimitReached {
        max: usize,
    },
    /// This instance takes no more home servers
    TvFull,
    /// The home server is already shared with this user, or they already have
    /// an invite
    TvShareExists,
    /// The user may not watch on this home server
    TvNoAccess,
    /// Another computer has taken this home server over. The one that signs in
    /// with the old credential stops serving everyone.
    TvReplaced,

    // ? Protected channel errors
    /// The channel's Text group is mid-resecure; the client refreshes its
    /// seats and text group, then retries. `reason` is one of
    /// `pending_removal`, `stale_epoch`, `stale_group`, `not_member`,
    /// `stale_seat_list`, `owner_device_lost`.
    ProtectedChannelResecuring {
        reason: String,
    },
    /// The caller is not on the channel's current seat list
    NotSeated,
    /// The seat list would exceed the per-channel seat ceiling
    SeatCapReached {
        max: usize,
    },
    /// The user already holds as many member devices in the channel's Text
    /// group as the enforced device cap allows
    DeviceCapReached {
        max: usize,
    },
    /// The route is refused on a protected channel
    ChannelProtected,
    /// The request sets a field a protected channel does not accept
    ProtectedFieldRefused {
        field: String,
    },
    /// The submitted seat list still names users the server removed from
    /// the channel (kick, ban, leaving the server, account deletion) since
    /// the stored list. The owner's client publishes a list without them
    /// first; adding one back later is an ordinary seat claim.
    SeatListNamesRemovedUsers {
        users: Vec<String>,
    },
    /// A kick or ban in a server with a protected channel, or a seat list
    /// that releases someone, needs a non-empty `X-Audit-Log-Reason`. The
    /// reason is not part of the signed list, so a refused list is re-sent
    /// with the same bytes and the header.
    RemovalReasonRequired,
    /// An ownership transfer of a server with protected channels must carry,
    /// for each of them, a seat list with a handover to the new owner;
    /// `channel_ids` names the channels the request lacks one for
    ProtectedHandoverRequired {
        channel_ids: Vec<String>,
    },
    /// A protect genesis whose history boundary is older than a message
    /// stored in the channel. Returned only after the byte-identical check,
    /// with nothing written; the owner's client re-signs with a newer
    /// boundary (docs/protected-channels-design.md 7.6 "S4")
    ProtectHistoryMoved,
    /// The same writer user already stored different bytes for this holder
    /// epoch's history link, or five distinct writer users already did
    /// (docs/protected-channels-design.md 7.6 "S4", 2.8)
    HistoryLinkExists,
    /// The client's advertised text protocol is below the server minimum
    /// for a v2 protected channel; `min` is that minimum (the server half of
    /// the protocol floor, docs/protected-channels-design.md 8.3 "As built";
    /// not yet in the 7.6 table)
    ProtectedClientOutdated {
        min: u32,
    },

    // ? Prot errors
    /// The Prot account holds less than the debit needs
    InsufficientProt {
        needed: i64,
        available: i64,
    },
    /// Prot is switched off in the config
    ProtDisabled,
    /// Prot sales are not open (`prot_sales_open`)
    ProtSalesClosed,
    /// The requested Prot pack is not valid (unknown pack, exact amount out
    /// of range, or both or neither of pack and exact amount given)
    ProtPackInvalid,
    /// The purchase would take the wallet over its cap
    ProtWalletCap {
        max: i64,
    },
    /// Prot bought within the hold period (`contribute_hold_hours`) cannot
    /// go into a tank or a pledge yet
    ProtHeldPurchase,
    /// The tank is frozen
    ProtTankFrozen,
    /// The goal no longer takes pledges
    ProtGoalClosed,
    /// The channel has threads, so it could never be protected: a launch goal
    /// cannot be put onto it
    ProtChannelHasThreads,
    /// The caller cannot do this with Prot right now (for example a checkout
    /// while a payment dispute is open)
    ProtNotEligible,
    /// The requested tier is below the seats already in use
    ProtTierBelowSeats,
    /// The idempotency key was used before with a different payload
    ProtIdempotencyConflict,
    /// The Prot ledger needs MongoDB running as a replica set (transactions)
    ProtReplicaSetRequired,
    /// Prot is not sold in the caller's country
    ProtRegionUnavailable,
    // ? Prot store (in-app purchase) errors
    /// In-app Prot purchases are not open for this store (or the caller is not on the preview list)
    ProtStoreClosed,
    /// The store product is not on sale
    ProtStoreProductUnknown,
    /// The store purchase could not be verified (signature, chain, bundle, environment)
    ProtStoreVerifyFailed,
    /// In-app purchases are not configured on this server
    ProtStoreUnavailable,

    // ? Protected channel file errors
    /// The upload would take the protected channel's stored files over its
    /// allowance. `used` counts the stored and reserved bytes, `allowance` is
    /// the channel's allowance; nothing was reserved
    ProtectedStorageFull {
        used: i64,
        allowance: i64,
    },
    /// The upload would take the uploader over their share of the protected
    /// channel's allowance. `used` is the uploader's live bytes, `max_share`
    /// their share of the channel's allowance; nothing was reserved
    ProtectedStorageShareFull {
        used: i64,
        max_share: i64,
    },
    /// A file id is unknown in this channel, not the caller's (user and
    /// device), not uploaded yet, already attached or deleted; nothing was attached
    ProtectedBlobInvalid,

    // ? Guest access errors
    /// Guest access is switched off on this instance
    /// (`[features.guests] enabled`)
    GuestsDisabled,
    /// A guest session tried something guests may not do, or a guest was
    /// refused for this server. The session itself is still good, so this
    /// is never a reason to sign the client out
    GuestNotAllowed,
    /// A guest tried to join a call that requires end-to-end encryption
    GuestCallEncrypted,
    /// The mailed code that turns a guest into a full account was wrong,
    /// expired, already used or out of tries, or the address was taken in
    /// the meantime. One answer for all of them: the client asks for a new
    /// code
    InvalidCode,
    /// A guest cap was reached: guests created from one network or
    /// site-wide, guests alive in one server, or upgrade mails for one
    /// guest or network. Which cap is not said
    GuestLimitReached,
}

#[macro_export]
macro_rules! create_error {
    ( $error: ident $( $tt:tt )? ) => {
        $crate::Error {
            error_type: $crate::ErrorType::$error $( $tt )?,
            location: format!("{}:{}:{}", file!(), line!(), column!()),
        }
    };
}

#[macro_export]
macro_rules! create_database_error {
    ( $operation: expr, $collection: expr ) => {
        $crate::create_error!(DatabaseError {
            operation: $operation.to_string(),
            collection: $collection.to_string()
        })
    };
}

#[macro_export]
#[cfg(debug_assertions)]
macro_rules! query {
    ( $self: ident, $type: ident, $collection: expr, $($rest:expr),+ ) => {
        Ok($self.$type($collection, $($rest),+).await.unwrap())
    };
}

#[macro_export]
#[cfg(not(debug_assertions))]
macro_rules! query {
    ( $self: ident, $type: ident, $collection: expr, $($rest:expr),+ ) => {
        $self.$type($collection, $($rest),+).await
            .map_err(|_| create_database_error!(stringify!($type), $collection))
    };
}

pub trait ToRevoltError<T> {
    #[track_caller]
    fn to_internal_error(self) -> Result<T, Error>;
}

impl<T, E: std::fmt::Debug + std::error::Error> ToRevoltError<T> for Result<T, E> {
    #[track_caller]
    fn to_internal_error(self) -> Result<T, Error> {
        let loc = Location::caller();

        self.map_err(|e| {
            log::error!("{e:?}");
            #[cfg(feature = "sentry")]
            sentry::capture_error(&e);

            Error {
                error_type: ErrorType::InternalError,
                location: format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
            }
        })
    }
}

impl<T> ToRevoltError<T> for Option<T> {
    #[track_caller]
    fn to_internal_error(self) -> Result<T, Error> {
        let loc = Location::caller();

        self.ok_or_else(|| Error {
            error_type: ErrorType::InternalError,
            location: format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::ErrorType;

    #[test]
    fn use_macro_to_construct_error() {
        let error = create_error!(LabelMe);
        assert!(matches!(error.error_type, ErrorType::LabelMe));
    }

    #[test]
    fn use_macro_to_construct_complex_error() {
        let error = create_error!(LabelMe);
        assert!(matches!(error.error_type, ErrorType::LabelMe));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn sec009_serialized_error_has_no_location() {
        let error = create_error!(InvalidCredentials);
        assert!(!error.location.is_empty());

        let value = serde_json::to_value(&error).unwrap();
        assert!(value.get("location").is_none());
        assert_eq!(value, serde_json::json!({ "type": "InvalidCredentials" }));

        // Logs keep it
        assert!(error.to_string().contains(&error.location));
    }

    /// The type the client keys its message on
    #[cfg(feature = "serde")]
    #[test]
    fn region_error_serializes_by_name() {
        let value = serde_json::to_value(create_error!(CipherRegionUnavailable)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "CipherRegionUnavailable" })
        );
    }

    /// The type the client keys its "set this device up again" prompt on
    /// (multi-device D8)
    #[cfg(feature = "serde")]
    #[test]
    fn device_removed_error_serializes_by_name() {
        let value = serde_json::to_value(create_error!(E2EEDeviceRemoved)).unwrap();
        assert_eq!(value, serde_json::json!({ "type": "E2EEDeviceRemoved" }));
    }

    /// The type the client keys its "this app shares a device" copy on
    #[cfg(feature = "serde")]
    #[test]
    fn device_held_elsewhere_error_serializes_by_name() {
        let value = serde_json::to_value(create_error!(E2EEDeviceHeldElsewhere)).unwrap();
        assert_eq!(value, serde_json::json!({ "type": "E2EEDeviceHeldElsewhere" }));
    }

    /// The type and the side the client keys its "encrypted only" notice on
    #[cfg(feature = "serde")]
    #[test]
    fn encryption_required_error_serializes_by_name() {
        let error = create_error!(EncryptionRequired {
            side: "sender".to_string(),
        });

        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "EncryptionRequired", "side": "sender" })
        );
        assert_eq!(
            serde_json::to_string(&error).unwrap(),
            r#"{"type":"EncryptionRequired","side":"sender"}"#
        );
    }

    /// The type and the action the client keys its "confirm an email first"
    /// copy on
    #[cfg(feature = "serde")]
    #[test]
    fn email_required_error_serializes_by_name() {
        let error = create_error!(EmailRequired {
            action: "join_server".to_string(),
        });

        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "EmailRequired", "action": "join_server" })
        );
        assert_eq!(
            serde_json::to_string(&error).unwrap(),
            r#"{"type":"EmailRequired","action":"join_server"}"#
        );
    }

    /// The type the client keys its "Call ended" notice on
    #[cfg(feature = "serde")]
    #[test]
    fn call_ended_error_serializes_by_name() {
        let value = serde_json::to_value(create_error!(CallEnded)).unwrap();
        assert_eq!(value, serde_json::json!({ "type": "CallEnded" }));
    }

    /// The type the client keys its "end the call first" prompt on; it
    /// carries no field
    #[cfg(feature = "serde")]
    #[test]
    fn voice_call_active_error_serializes_by_name() {
        let error = create_error!(VoiceCallActive);
        assert!(!error.location.is_empty());

        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(value, serde_json::json!({ "type": "VoiceCallActive" }));
        assert_eq!(
            serde_json::to_string(&error).unwrap(),
            r#"{"type":"VoiceCallActive"}"#
        );

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        assert!(matches!(decoded.error_type, ErrorType::VoiceCallActive));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn sec009_serialized_error_with_fields_has_no_location() {
        let error = create_error!(DatabaseError {
            operation: "find_one".to_string(),
            collection: "accounts".to_string(),
        });

        let value = serde_json::to_value(&error).unwrap();
        assert!(value.get("location").is_none());
        assert_eq!(
            value,
            serde_json::json!({
                "type": "DatabaseError",
                "operation": "find_one",
                "collection": "accounts",
            })
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn sec009_error_without_location_deserializes() {
        let error = serde_json::from_str::<crate::Error>(r#"{"type":"InvalidCredentials"}"#)
            .expect("an error body without `location`");
        assert!(matches!(error.error_type, ErrorType::InvalidCredentials));
        assert!(error.location.is_empty());

        // Bodies from older servers still carry it, and still parse
        let error = serde_json::from_str::<crate::Error>(
            r#"{"type":"InvalidCredentials","location":"src/lib.rs:1:1"}"#,
        )
        .expect("an error body with `location`");
        assert!(matches!(error.error_type, ErrorType::InvalidCredentials));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn sec009_error_with_fields_round_trips() {
        let error = create_error!(DatabaseError {
            operation: "find_one".to_string(),
            collection: "accounts".to_string(),
        });

        let body = serde_json::to_string(&error).unwrap();
        assert!(!body.contains("location"));

        let decoded = serde_json::from_str::<crate::Error>(&body).unwrap();
        match decoded.error_type {
            ErrorType::DatabaseError {
                operation,
                collection,
            } => {
                assert_eq!(operation, "find_one");
                assert_eq!(collection, "accounts");
            }
            other => panic!("unexpected error type {other:?}"),
        }
        assert!(decoded.location.is_empty());
    }

    /// C1 (W2 audit): the type the owner's client keys on, and the users it
    /// must leave out of its next list, survive a round trip
    #[cfg(feature = "serde")]
    #[test]
    fn seat_list_names_removed_users_round_trips() {
        let error = create_error!(SeatListNamesRemovedUsers {
            users: vec![
                "01HZXBBBBBBBBBBBBBBBBBBBBB".to_string(),
                "01HZXCCCCCCCCCCCCCCCCCCCCC".to_string(),
            ],
        });

        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "type": "SeatListNamesRemovedUsers",
                "users": ["01HZXBBBBBBBBBBBBBBBBBBBBB", "01HZXCCCCCCCCCCCCCCCCCCCCC"],
            })
        );

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        match decoded.error_type {
            ErrorType::SeatListNamesRemovedUsers { users } => assert_eq!(
                users,
                ["01HZXBBBBBBBBBBBBBBBBBBBBB", "01HZXCCCCCCCCCCCCCCCCCCCCC"]
            ),
            other => panic!("unexpected error type {other:?}"),
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn prot_errors_serialize_by_name_with_fields() {
        let error = create_error!(InsufficientProt {
            needed: 500,
            available: 120,
        });
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "InsufficientProt", "needed": 500, "available": 120 })
        );

        let value = serde_json::to_value(create_error!(ProtWalletCap { max: 100_000 })).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "ProtWalletCap", "max": 100_000 })
        );

        let value = serde_json::to_value(create_error!(ProtRegionUnavailable)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "ProtRegionUnavailable" })
        );
    }

    /// The types the client keys its store messages on; none carries a field
    #[cfg(feature = "serde")]
    #[test]
    fn prot_store_errors_serialize_by_name() {
        let cases = [
            (create_error!(ProtStoreClosed), "ProtStoreClosed"),
            (
                create_error!(ProtStoreProductUnknown),
                "ProtStoreProductUnknown",
            ),
            (
                create_error!(ProtStoreVerifyFailed),
                "ProtStoreVerifyFailed",
            ),
            (create_error!(ProtStoreUnavailable), "ProtStoreUnavailable"),
        ];

        for (error, name) in cases {
            let value = serde_json::to_value(&error).unwrap();
            assert_eq!(value, serde_json::json!({ "type": name }));

            let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
            assert_eq!(format!("{:?}", decoded.error_type), name);
        }
    }

    /// S2-D20: the type the kick, ban and seat-list dialogs key on, with no
    /// fields
    #[cfg(feature = "serde")]
    #[test]
    fn removal_reason_required_round_trips() {
        let value = serde_json::to_value(create_error!(RemovalReasonRequired)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "RemovalReasonRequired" })
        );

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        assert!(matches!(
            decoded.error_type,
            ErrorType::RemovalReasonRequired
        ));
    }

    /// S2-D25 [S2b]: the channels still lacking a handover survive a round
    /// trip under `channel_ids`
    #[cfg(feature = "serde")]
    #[test]
    fn protected_handover_required_round_trips() {
        let error = create_error!(ProtectedHandoverRequired {
            channel_ids: vec![
                "01HZXDDDDDDDDDDDDDDDDDDDDD".to_string(),
                "01HZXEEEEEEEEEEEEEEEEEEEEE".to_string(),
            ],
        });

        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "type": "ProtectedHandoverRequired",
                "channel_ids": ["01HZXDDDDDDDDDDDDDDDDDDDDD", "01HZXEEEEEEEEEEEEEEEEEEEEE"],
            })
        );

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        match decoded.error_type {
            ErrorType::ProtectedHandoverRequired { channel_ids } => assert_eq!(
                channel_ids,
                ["01HZXDDDDDDDDDDDDDDDDDDDDD", "01HZXEEEEEEEEEEEEEEEEEEEEE"]
            ),
            other => panic!("unexpected error type {other:?}"),
        }
    }

    /// S4 (#274): the type the bridge's protect retry keys on, with no
    /// fields
    #[cfg(feature = "serde")]
    #[test]
    fn protect_history_moved_round_trips() {
        let value = serde_json::to_value(create_error!(ProtectHistoryMoved)).unwrap();
        assert_eq!(value, serde_json::json!({ "type": "ProtectHistoryMoved" }));

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        assert!(matches!(decoded.error_type, ErrorType::ProtectHistoryMoved));
    }

    /// S4 (#274): a refused history link write, with no fields
    #[cfg(feature = "serde")]
    #[test]
    fn history_link_exists_round_trips() {
        let value = serde_json::to_value(create_error!(HistoryLinkExists)).unwrap();
        assert_eq!(value, serde_json::json!({ "type": "HistoryLinkExists" }));

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        assert!(matches!(decoded.error_type, ErrorType::HistoryLinkExists));
    }

    /// S4 protocol floor: the minimum survives a round trip under `min`
    #[cfg(feature = "serde")]
    #[test]
    fn protected_client_outdated_round_trips() {
        let value =
            serde_json::to_value(create_error!(ProtectedClientOutdated { min: 2 })).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "type": "ProtectedClientOutdated", "min": 2 })
        );

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        match decoded.error_type {
            ErrorType::ProtectedClientOutdated { min } => assert_eq!(min, 2),
            other => panic!("unexpected error type {other:?}"),
        }
    }

    /// S3: the counts the client shows survive a round trip under `used` and
    /// `allowance`, past the 32-bit range
    #[cfg(feature = "serde")]
    #[test]
    fn protected_storage_full_round_trips() {
        let error = create_error!(ProtectedStorageFull {
            used: 4_900_000_000,
            allowance: 5_000_000_000,
        });

        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "type": "ProtectedStorageFull",
                "used": 4_900_000_000_i64,
                "allowance": 5_000_000_000_i64,
            })
        );

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        match decoded.error_type {
            ErrorType::ProtectedStorageFull { used, allowance } => {
                assert_eq!(used, 4_900_000_000);
                assert_eq!(allowance, 5_000_000_000);
            }
            other => panic!("unexpected error type {other:?}"),
        }
    }

    /// S3: the uploader's live bytes and their share survive a round trip
    /// under `used` and `max_share`, past the 32-bit range
    #[cfg(feature = "serde")]
    #[test]
    fn protected_storage_share_full_round_trips() {
        let error = create_error!(ProtectedStorageShareFull {
            used: 4_400_000_000,
            max_share: 4_500_000_000,
        });

        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "type": "ProtectedStorageShareFull",
                "used": 4_400_000_000_i64,
                "max_share": 4_500_000_000_i64,
            })
        );

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        match decoded.error_type {
            ErrorType::ProtectedStorageShareFull { used, max_share } => {
                assert_eq!(used, 4_400_000_000);
                assert_eq!(max_share, 4_500_000_000);
            }
            other => panic!("unexpected error type {other:?}"),
        }
    }

    /// S3: a refused claim, with no fields
    #[cfg(feature = "serde")]
    #[test]
    fn protected_blob_invalid_round_trips() {
        let value = serde_json::to_value(create_error!(ProtectedBlobInvalid)).unwrap();
        assert_eq!(value, serde_json::json!({ "type": "ProtectedBlobInvalid" }));

        let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
        assert!(matches!(decoded.error_type, ErrorType::ProtectedBlobInvalid));
    }

    /// The types the client keys its guest notices on; none carries a field
    #[cfg(feature = "serde")]
    #[test]
    fn guest_errors_serialize_by_name() {
        let cases = [
            (create_error!(GuestsDisabled), "GuestsDisabled"),
            (create_error!(GuestNotAllowed), "GuestNotAllowed"),
            (create_error!(GuestCallEncrypted), "GuestCallEncrypted"),
        ];

        for (error, name) in cases {
            let value = serde_json::to_value(&error).unwrap();
            assert_eq!(value, serde_json::json!({ "type": name }));

            let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
            assert_eq!(format!("{:?}", decoded.error_type), name);
        }
    }

    /// The types the client keys its guest sign-up and upgrade notices on;
    /// neither carries a field
    #[cfg(feature = "serde")]
    #[test]
    fn guest_lifecycle_errors_serialize_by_name() {
        let cases = [
            (create_error!(InvalidCode), "InvalidCode"),
            (create_error!(GuestLimitReached), "GuestLimitReached"),
        ];

        for (error, name) in cases {
            let value = serde_json::to_value(&error).unwrap();
            assert_eq!(value, serde_json::json!({ "type": name }));

            let decoded = serde_json::from_value::<crate::Error>(value).unwrap();
            assert_eq!(format!("{:?}", decoded.error_type), name);
        }
    }
}
