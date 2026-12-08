#[cfg(feature = "validator")]
use validator::Validate;

use super::Session;

#[cfg(feature = "validator")]
use super::RE_DISPLAY_NAME;

auto_derived!(
    /// # Guest Landing
    ///
    /// Where the client takes a guest that was just created
    pub struct GuestLanding {
        /// Id of the server the guest joined
        pub server: String,

        /// Id of the channel to open, when there is one the guest can see
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub channel: Option<String>,

        /// Id of the voice channel to join on arrival, when the server chose
        /// one and the guest may join it
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub voice_channel: Option<String>,
    }

    /// Outcome of creating a guest. There is only the one; it is named like
    /// the login reply's `result`, which the client reads the same way
    pub enum GuestCreateResult {
        Success,
    }

    /// # Guest Upgraded
    pub struct GuestUpgradeResponse {
        /// The account is a full account from here on. The client reconnects
        /// its event socket to pick that up
        pub reconnect: bool,
    }
);

// The bodies below carry an invite, a captcha answer, an email address, a
// mailed code, a password or a session token, so each gets a hand-written
// `Debug` that prints none of them (the same rule as the passkey bodies). An
// optional secret prints as `Some("<redacted>")` or `None`.

const REDACTED: &str = "<redacted>";

fn redacted_option(value: &Option<String>) -> Option<&'static str> {
    value.as_ref().map(|_| REDACTED)
}

/// # Create Guest
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataCreateGuest {
    /// Code of the server invite the guest joins through
    #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
    pub invite: String,

    /// Name the guest is shown under
    #[cfg_attr(
        feature = "validator",
        validate(length(min = 2, max = 32), regex = "RE_DISPLAY_NAME")
    )]
    pub display_name: String,

    /// Captcha verification code
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    #[cfg_attr(feature = "validator", validate(length(min = 1, max = 4096)))]
    pub captcha: Option<String>,
}

impl std::fmt::Debug for DataCreateGuest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataCreateGuest {
            invite: _,
            display_name,
            captcha,
        } = self;
        f.debug_struct("DataCreateGuest")
            .field("invite", &REDACTED)
            .field("display_name", display_name)
            .field("captcha", &redacted_option(captcha))
            .finish()
    }
}

/// # Guest Created
///
/// Shaped like a successful login (`result`, `_id`, `user_id`, `token`,
/// `name`), so the client keeps the session the same way, plus where to take
/// the guest
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[derive(Clone, Eq, PartialEq)]
pub struct ResponseCreateGuest {
    /// Always `Success`
    pub result: GuestCreateResult,

    /// Id of the new session
    #[cfg_attr(feature = "serde", serde(rename = "_id"))]
    pub id: String,

    /// Id of the new guest user
    pub user_id: String,

    /// Session token
    pub token: String,

    /// Display name of the session
    pub name: String,

    /// Where the client takes the guest
    pub landing: GuestLanding,
}

impl ResponseCreateGuest {
    /// The reply for a guest that was just created, from its new session
    pub fn new(session: Session, landing: GuestLanding) -> Self {
        // Destructured, so a new session field has to be dealt with here
        let Session {
            id,
            user_id,
            token,
            name,
            last_seen: _,
            origin: _,
            subscription: _,
        } = session;

        Self {
            result: GuestCreateResult::Success,
            id,
            user_id,
            token,
            name,
            landing,
        }
    }
}

impl std::fmt::Debug for ResponseCreateGuest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let ResponseCreateGuest {
            result,
            id,
            user_id,
            token: _,
            name,
            landing,
        } = self;
        f.debug_struct("ResponseCreateGuest")
            .field("result", result)
            .field("id", id)
            .field("user_id", user_id)
            .field("token", &REDACTED)
            .field("name", name)
            .field("landing", landing)
            .finish()
    }
}

/// # Start Guest Upgrade
///
/// Asks for a code to be mailed to the address the guest wants to keep the
/// account under
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataGuestUpgradeStart {
    /// Email address for the account
    #[cfg_attr(feature = "validator", validate(length(min = 1, max = 320)))]
    pub email: String,

    /// Captcha verification code
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    #[cfg_attr(feature = "validator", validate(length(min = 1, max = 4096)))]
    pub captcha: Option<String>,
}

impl std::fmt::Debug for DataGuestUpgradeStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataGuestUpgradeStart { email: _, captcha } = self;
        f.debug_struct("DataGuestUpgradeStart")
            .field("email", &REDACTED)
            .field("captcha", &redacted_option(captcha))
            .finish()
    }
}

/// # Finish Guest Upgrade
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataGuestUpgradeFinish {
    /// The code that was mailed
    #[cfg_attr(feature = "validator", validate(length(min = 1, max = 64)))]
    pub code: String,

    /// Password for the account. Only its upper bound is checked here; the
    /// password rules answer with their own error types
    #[cfg_attr(feature = "validator", validate(length(max = 1024)))]
    pub password: String,
}

impl std::fmt::Debug for DataGuestUpgradeFinish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataGuestUpgradeFinish {
            code: _,
            password: _,
        } = self;
        f.debug_struct("DataGuestUpgradeFinish")
            .field("code", &REDACTED)
            .field("password", &REDACTED)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "SECRET-MARKER";

    fn session() -> Session {
        serde_json::from_value(json!({
            "_id": "01SESSION",
            "user_id": "01GUESTUSER",
            "token": "session-token",
            "name": "Guest",
            "last_seen": "2026-12-07T00:00:00.000Z",
            "origin": "https://example.com"
        }))
        .expect("`Session`")
    }

    fn landing() -> GuestLanding {
        GuestLanding {
            server: "01SERVER".to_string(),
            channel: Some("01CHANNEL".to_string()),
            voice_channel: None,
        }
    }

    /// The flat, login-shaped reply the client parses: these six keys and
    /// no others (nothing else from the session is sent)
    #[test]
    fn created_reply_is_the_flat_login_shape_plus_landing() {
        let reply = ResponseCreateGuest::new(session(), landing());
        let value = serde_json::to_value(&reply).expect("`Value`");

        assert_eq!(
            value,
            json!({
                "result": "Success",
                "_id": "01SESSION",
                "user_id": "01GUESTUSER",
                "token": "session-token",
                "name": "Guest",
                "landing": { "server": "01SERVER", "channel": "01CHANNEL" }
            })
        );

        let mut keys: Vec<&str> = value
            .as_object()
            .expect("JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["_id", "landing", "name", "result", "token", "user_id"]
        );

        let decoded: ResponseCreateGuest = serde_json::from_value(value).expect("round trip");
        assert_eq!(decoded, reply);
    }

    /// Only `Success` is a guest creation reply
    #[test]
    fn created_reply_takes_no_other_result() {
        let mut value =
            serde_json::to_value(ResponseCreateGuest::new(session(), landing())).expect("`Value`");
        for other in ["MFA", "Disabled", "success", ""] {
            value["result"] = json!(other);
            assert!(
                serde_json::from_value::<ResponseCreateGuest>(value.clone()).is_err(),
                "{other}"
            );
        }
    }

    #[test]
    fn landing_skips_what_is_absent() {
        let bare = GuestLanding {
            server: "01SERVER".to_string(),
            channel: None,
            voice_channel: None,
        };
        assert_eq!(
            serde_json::to_value(&bare).expect("`Value`"),
            json!({ "server": "01SERVER" })
        );
        assert_eq!(
            serde_json::from_value::<GuestLanding>(json!({ "server": "01SERVER" }))
                .expect("`GuestLanding`"),
            bare
        );

        let full = GuestLanding {
            server: "01SERVER".to_string(),
            channel: Some("01CHANNEL".to_string()),
            voice_channel: Some("01VOICE".to_string()),
        };
        assert_eq!(
            serde_json::to_value(&full).expect("`Value`"),
            json!({
                "server": "01SERVER",
                "channel": "01CHANNEL",
                "voice_channel": "01VOICE"
            })
        );
    }

    #[test]
    fn create_body_shape() {
        let bare: DataCreateGuest =
            serde_json::from_value(json!({ "invite": "abcdefgh", "display_name": "Sam" }))
                .expect("a body without a captcha");
        assert_eq!(bare.invite, "abcdefgh");
        assert_eq!(bare.display_name, "Sam");
        assert_eq!(bare.captcha, None);
        assert_eq!(
            serde_json::to_value(&bare).expect("`Value`"),
            json!({ "invite": "abcdefgh", "display_name": "Sam" })
        );

        let full: DataCreateGuest = serde_json::from_value(json!({
            "invite": "abcdefgh",
            "display_name": "Sam",
            "captcha": "captcha-answer"
        }))
        .expect("a body with a captcha");
        assert_eq!(full.captcha.as_deref(), Some("captcha-answer"));

        // Both fields are needed
        assert!(
            serde_json::from_value::<DataCreateGuest>(json!({ "invite": "abcdefgh" })).is_err()
        );
        assert!(
            serde_json::from_value::<DataCreateGuest>(json!({ "display_name": "Sam" })).is_err()
        );
    }

    #[test]
    fn upgrade_body_shapes() {
        let start: DataGuestUpgradeStart =
            serde_json::from_value(json!({ "email": "sam@example.com" }))
                .expect("a start body without a captcha");
        assert_eq!(start.email, "sam@example.com");
        assert_eq!(start.captcha, None);
        assert_eq!(
            serde_json::to_value(&start).expect("`Value`"),
            json!({ "email": "sam@example.com" })
        );
        assert!(serde_json::from_value::<DataGuestUpgradeStart>(json!({})).is_err());

        let finish: DataGuestUpgradeFinish =
            serde_json::from_value(json!({ "code": "12345678", "password": "a long password" }))
                .expect("a finish body");
        assert_eq!(finish.code, "12345678");
        assert_eq!(finish.password, "a long password");
        assert!(
            serde_json::from_value::<DataGuestUpgradeFinish>(json!({ "code": "12345678" }))
                .is_err()
        );
        assert!(
            serde_json::from_value::<DataGuestUpgradeFinish>(json!({ "password": "a long one" }))
                .is_err()
        );

        assert_eq!(
            serde_json::to_value(GuestUpgradeResponse { reconnect: true }).expect("`Value`"),
            json!({ "reconnect": true })
        );
    }

    /// Fails if: any of these goes back to a derived `Debug`, or its own
    /// prints an invite, captcha answer, email, code, password or token.
    /// Plain and `{:#?}` alike.
    #[test]
    fn debug_prints_no_invite_code_password_or_token() {
        let secret = || SECRET.to_string();

        let create = DataCreateGuest {
            invite: secret(),
            display_name: "Sam".to_string(),
            captcha: Some(secret()),
        };
        let created = ResponseCreateGuest {
            token: secret(),
            ..ResponseCreateGuest::new(session(), landing())
        };
        let start = DataGuestUpgradeStart {
            email: secret(),
            captcha: Some(secret()),
        };
        let finish = DataGuestUpgradeFinish {
            code: secret(),
            password: secret(),
        };

        // The control: the marker is in every value
        for wire in [
            serde_json::to_string(&create).unwrap(),
            serde_json::to_string(&created).unwrap(),
            serde_json::to_string(&start).unwrap(),
            serde_json::to_string(&finish).unwrap(),
        ] {
            assert!(wire.contains(SECRET), "{wire}");
        }

        for printed in [
            format!("{create:?}"),
            format!("{create:#?}"),
            format!("{created:?}"),
            format!("{created:#?}"),
            format!("{start:?}"),
            format!("{start:#?}"),
            format!("{finish:?}"),
            format!("{finish:#?}"),
            format!("{:?}", Some(&finish)),
            format!("{:?}", vec![created.clone()]),
        ] {
            assert!(!printed.contains(SECRET), "{printed}");
            assert!(printed.contains("<redacted>"), "{printed}");
        }

        // What is not a secret stays readable
        assert!(format!("{create:?}").contains(r#"display_name: "Sam""#));
        let printed = format!("{created:?}");
        assert!(printed.contains(r#"user_id: "01GUESTUSER""#), "{printed}");
        assert!(printed.contains(r#"server: "01SERVER""#), "{printed}");

        // An absent optional secret prints as absent, not as redacted
        let bare = DataGuestUpgradeStart {
            captcha: None,
            ..start
        };
        assert!(format!("{bare:?}").contains("captcha: None"));
    }

    #[cfg(feature = "validator")]
    #[test]
    fn create_body_bounds() {
        use validator::Validate;

        let data = |invite: &str, display_name: &str, captcha: Option<&str>| DataCreateGuest {
            invite: invite.to_string(),
            display_name: display_name.to_string(),
            captcha: captcha.map(str::to_string),
        };

        assert!(data("abcdefgh", "Sam", None).validate().is_ok());
        assert!(data("abcdefgh", "Sam", Some("answer")).validate().is_ok());
        assert!(data(&"a".repeat(128), &"s".repeat(32), None)
            .validate()
            .is_ok());

        assert!(data("", "Sam", None).validate().is_err());
        assert!(data(&"a".repeat(129), "Sam", None).validate().is_err());
        assert!(data("abcdefgh", "S", None).validate().is_err());
        assert!(data("abcdefgh", &"s".repeat(33), None).validate().is_err());
        assert!(data("abcdefgh", "Sa\nm", None).validate().is_err());
        assert!(data("abcdefgh", "Sa\u{200B}m", None).validate().is_err());
        assert!(data("abcdefgh", "Sam", Some("")).validate().is_err());
        assert!(data("abcdefgh", "Sam", Some(&"c".repeat(4097)))
            .validate()
            .is_err());
    }

    #[cfg(feature = "validator")]
    #[test]
    fn upgrade_body_bounds() {
        use validator::Validate;

        let start = |email: &str, captcha: Option<&str>| DataGuestUpgradeStart {
            email: email.to_string(),
            captcha: captcha.map(str::to_string),
        };
        assert!(start("sam@example.com", None).validate().is_ok());
        assert!(start("", None).validate().is_err());
        assert!(start(&"e".repeat(321), None).validate().is_err());
        assert!(start("sam@example.com", Some("")).validate().is_err());

        let finish = |code: &str, password: &str| DataGuestUpgradeFinish {
            code: code.to_string(),
            password: password.to_string(),
        };
        assert!(finish("12345678", "a long password").validate().is_ok());
        // A short password is the password check's to refuse, with its own type
        assert!(finish("12345678", "").validate().is_ok());
        assert!(finish("", "a long password").validate().is_err());
        assert!(finish(&"1".repeat(65), "a long password")
            .validate()
            .is_err());
        assert!(finish("12345678", &"p".repeat(1025)).validate().is_err());
    }
}
