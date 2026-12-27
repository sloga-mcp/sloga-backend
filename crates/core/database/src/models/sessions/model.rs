use iso8601_timestamp::Timestamp;

use crate::{events::client::EventV1, Database, E2EEIdentity};
use revolt_result::Result;

auto_derived_partial!(
    /// Session information
    pub struct Session {
        /// Unique Id
        #[serde(rename = "_id")]
        pub id: String,

        /// User Id
        pub user_id: String,

        /// Session token
        pub token: String,

        /// Display name
        pub name: String,

        /// When the session was last logged in
        pub last_seen: Timestamp,

        /// Where the session originated from
        ///
        /// This could be used to differentiate sessions that come from staging/test vs prod, etc.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub origin: Option<String>,

        /// Web Push subscription
        #[serde(skip_serializing_if = "Option::is_none")]
        pub subscription: Option<WebPushSubscription>,

        /// Whether this session belongs to a temporary guest
        ///
        /// Set once when the guest is created and never by a client. The
        /// ordinary session guards refuse a session carrying it, so a guest
        /// token only works on the routes that accept guests explicitly.
        #[serde(default, skip_serializing_if = "crate::if_false")]
        pub guest: bool,
    },
    "PartialSession"
);

auto_derived!(
    /// Web Push subscription
    pub struct WebPushSubscription {
        pub endpoint: String,
        pub p256dh: String,
        pub auth: String,

        /// Delivery mechanism, absent for browser Web Push subscriptions
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<PushSubscriptionKind>,

        /// This session wants direct messages, groups, friend requests and calls only
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chats_only: Option<bool>,

        /// This session must not be rung for incoming calls
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub no_ring: Option<bool>,
    }

    /// Push subscription delivery mechanism
    #[serde(rename_all = "lowercase")]
    pub enum PushSubscriptionKind {
        /// UnifiedPush distributor endpoint
        UnifiedPush,
    }
);

impl Session {
    /// Save model
    #[cfg(any(test, feature = "test-fixtures"))]
    pub async fn save(&self, db: &Database) -> Result<()> {
        db.save_session(self).await
    }

    /// Delete session
    ///
    /// Once the row is gone the `DeleteSession` event is always published.
    /// An error from revoking the session's devices is returned after it.
    pub async fn delete(self, db: &Database) -> Result<()> {
        // Delete from database
        db.delete_session(&self.id).await?;

        // An E2EE device dies with the session it is bound to: remove its
        // keys and queued envelopes and notify peers. The result is kept
        // for the end: the row is gone already, so the event below is due
        // whether this worked or not
        let devices_revoked =
            E2EEIdentity::revoke_devices_for_session(db, &self.user_id, &self.id).await;

        // Create and push event
        EventV1::DeleteSession {
            user_id: self.user_id.clone(),
            session_id: self.id,
        }
        .private(self.user_id)
        .await;

        devices_revoked
    }
}

#[cfg(test)]
mod tests {
    use super::{PushSubscriptionKind, WebPushSubscription};

    #[test]
    fn subscription_without_kind_loads_and_saves_without_kind() {
        let sub: WebPushSubscription =
            serde_json::from_str(r#"{"endpoint":"e","p256dh":"p","auth":"a"}"#).unwrap();
        assert_eq!(sub.kind, None);

        let value = serde_json::to_value(&sub).unwrap();
        assert!(value.get("kind").is_none());
    }

    #[test]
    fn unifiedpush_kind_round_trips_as_lowercase() {
        let sub = WebPushSubscription {
            endpoint: "e".to_string(),
            p256dh: "p".to_string(),
            auth: "a".to_string(),
            kind: Some(PushSubscriptionKind::UnifiedPush),
            chats_only: None,
            no_ring: None,
        };

        let value = serde_json::to_value(&sub).unwrap();
        assert_eq!(value["kind"], "unifiedpush");

        let back: WebPushSubscription = serde_json::from_value(value).unwrap();
        assert_eq!(back, sub);
    }

    fn preferences(chats_only: Option<bool>, no_ring: Option<bool>) -> WebPushSubscription {
        WebPushSubscription {
            endpoint: "e".to_string(),
            p256dh: "p".to_string(),
            auth: "a".to_string(),
            kind: None,
            chats_only,
            no_ring,
        }
    }

    #[test]
    fn subscription_without_preferences_loads_and_saves_without_them() {
        // Every subscription stored before the preferences existed looks like this
        let sub: WebPushSubscription =
            serde_json::from_str(r#"{"endpoint":"e","p256dh":"p","auth":"a"}"#).unwrap();
        assert_eq!(sub.chats_only, None);
        assert_eq!(sub.no_ring, None);

        let value = serde_json::to_value(&sub).unwrap();
        assert!(value.get("chats_only").is_none());
        assert!(value.get("no_ring").is_none());
    }

    #[test]
    fn chats_only_round_trips() {
        let sub = preferences(Some(true), None);

        let value = serde_json::to_value(&sub).unwrap();
        assert_eq!(value["chats_only"], true);
        assert!(value.get("no_ring").is_none());

        let back: WebPushSubscription = serde_json::from_value(value).unwrap();
        assert_eq!(back, sub);
    }

    #[test]
    fn no_ring_round_trips() {
        let sub = preferences(None, Some(true));

        let value = serde_json::to_value(&sub).unwrap();
        assert_eq!(value["no_ring"], true);
        assert!(value.get("chats_only").is_none());

        let back: WebPushSubscription = serde_json::from_value(value).unwrap();
        assert_eq!(back, sub);
    }

    #[test]
    fn false_preference_is_saved_as_false() {
        // Only an unset preference is left out; a session that turned one
        // off keeps that answer
        let sub = preferences(Some(false), Some(false));

        let value = serde_json::to_value(&sub).unwrap();
        assert_eq!(value["chats_only"], false);
        assert_eq!(value["no_ring"], false);

        let back: WebPushSubscription = serde_json::from_value(value).unwrap();
        assert_eq!(back, sub);
    }

    #[test]
    fn preferences_survive_the_api_conversion_both_ways() {
        // The two fields have the same type, so the compiler accepts one
        // copied into the other; different values make that show
        let sub = preferences(Some(true), Some(false));

        let api: revolt_models::v0::WebPushSubscription = sub.clone().into();
        assert_eq!(api.chats_only, Some(true));
        assert_eq!(api.no_ring, Some(false));

        let back: WebPushSubscription = api.into();
        assert_eq!(back, sub);
    }
}

#[cfg(test)]
mod delete_tests {
    use iso8601_timestamp::Timestamp;

    use super::Session;
    use crate::{E2EEIdentity, E2EESignedKey, User};

    const USER: &str = "01JA0000000000000000000SD1";

    fn session(id: &str) -> Session {
        Session {
            id: id.to_string(),
            user_id: USER.to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: false,
        }
    }

    /// A device of `USER` whose keys were last published from `session_id`
    fn device(device_id: &str, session_id: &str) -> E2EEIdentity {
        E2EEIdentity {
            id: E2EEIdentity::composite_id(USER, device_id),
            user_id: USER.to_string(),
            device_id: device_id.to_string(),
            protocol_version: 1,
            ed25519_key: "ed25519".to_string(),
            curve25519_key: "curve25519".to_string(),
            signature: "signature".to_string(),
            fallback_key: E2EESignedKey {
                key_id: "fallback0".to_string(),
                key: "fallback".to_string(),
                signature: "signature".to_string(),
            },
            previous_fallback_key: None,
            created_at: Timestamp::now_utc(),
            last_seen_at: Timestamp::now_utc(),
            last_session_id: session_id.to_string(),
            features: 0,
            features_signature: None,
        }
    }

    /// Fails if: deleting a session leaves its row or a device bound to it,
    /// takes another session or that session's device with it, or answers
    /// an error for a session that is already gone.
    #[tokio::test]
    async fn delete_removes_the_session_and_the_devices_bound_to_it() {
        database_test!(|db| async move {
            // A revocation writes the device flag, which is stored on the user
            db.insert_user(&User {
                id: USER.to_string(),
                username: "SessionDelete".to_string(),
                discriminator: "1007".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();

            let gone = session("01JA000000000000000000SDS1");
            let kept = session("01JA000000000000000000SDS2");
            db.insert_session(&gone).await.unwrap();
            db.insert_session(&kept).await.unwrap();

            let gone_device = device("0a", &gone.id);
            let kept_device = device("0b", &kept.id);
            db.insert_e2ee_identity(&gone_device).await.unwrap();
            db.insert_e2ee_identity(&kept_device).await.unwrap();
            assert_eq!(
                db.fetch_sessions(USER).await.unwrap().len(),
                2,
                "the control: both sessions are stored"
            );
            assert_eq!(
                db.fetch_e2ee_identities(USER).await.unwrap().len(),
                2,
                "the control: both devices are stored"
            );

            gone.clone()
                .delete(&db)
                .await
                .expect("the session is deleted");

            assert!(db.fetch_session(&gone.id).await.is_err(), "the row was left");
            assert!(
                db.fetch_session_by_token(&gone.token).await.is_err(),
                "the token still finds a session"
            );
            assert!(
                db.fetch_e2ee_identity(USER, &gone_device.device_id)
                    .await
                    .is_err(),
                "the device outlived its session"
            );

            assert!(db.fetch_session(&kept.id).await.is_ok(), "another session went with it");
            assert!(
                db.fetch_e2ee_identity(USER, &kept_device.device_id)
                    .await
                    .is_ok(),
                "another session's device went with it"
            );

            // A session that is already gone: nothing to remove, no error
            gone.delete(&db)
                .await
                .expect("deleting it again is not an error");
            assert_eq!(db.fetch_sessions(USER).await.unwrap().len(), 1);
            assert_eq!(db.fetch_e2ee_identities(USER).await.unwrap().len(), 1);
        });
    }

    /// The body of `Session::delete` as written above, comment lines and
    /// all whitespace dropped
    fn delete_body() -> String {
        const SOURCE: &str = include_str!("model.rs");
        // Braces are written as escapes here so that the ones in this
        // module still pair up for a scan that counts them
        const SIGNATURE: &str = "pub async fn delete(self, db: &Database) -> Result<()> \u{7b}\n";
        const END: &str = "\n    \u{7d}\n";

        // The first match is the method: this module comes after it
        let start = SOURCE.find(SIGNATURE).expect("`Session::delete`") + SIGNATURE.len();
        let end = start + SOURCE[start..].find(END).expect("the end of `Session::delete`");

        SOURCE[start..end]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(str::chars)
            .filter(|ch| !ch.is_whitespace())
            .collect()
    }

    /// Nothing here can make the device revocation fail (the reference
    /// driver's calls behind it never do) or read a published event, so the
    /// order inside `Session::delete` is pinned on the source instead.
    ///
    /// Fails if: the row delete is no longer the first step or no longer
    /// ends the call on its own error; the event is published before the
    /// revocation was tried; a failed revocation ends the call (`?`,
    /// `return`) before the event is published; the publish is put under a
    /// condition; or the call answers something other than what the
    /// revocation gave.
    #[test]
    fn delete_publishes_the_event_whatever_the_device_revocation_answers() {
        let code = delete_body();

        const ROW: &str = "db.delete_session(&self.id).await?;";
        const DEVICES: &str = "letdevices_revoked=\
            E2EEIdentity::revoke_devices_for_session(db,&self.user_id,&self.id).await;";
        const EVENT: &str = "EventV1::DeleteSession";
        const PUBLISH: &str = ".private(self.user_id).await;";

        let at = |needle: &str| {
            assert_eq!(code.matches(needle).count(), 1, "`{}` once", needle);
            code.find(needle).unwrap()
        };

        assert!(code.starts_with(ROW), "{}", code);
        assert!(at(ROW) < at(DEVICES));
        assert!(at(DEVICES) < at(EVENT));
        assert!(at(EVENT) < at(PUBLISH));

        // Nothing between the row delete and the publish may return early
        let published = at(PUBLISH) + PUBLISH.len();
        let between = &code[at(ROW) + ROW.len()..published];
        assert!(!between.contains('?'), "an early return: {}", between);
        assert!(!between.contains("return"), "an early return: {}", between);

        // The publish is the last statement, and the revocation's result
        // is the answer
        assert_eq!(&code[published..], "devices_revoked", "{}", code);

        assert_eq!(code.matches("delete_session(").count(), 1);
        assert_eq!(code.matches("revoke_devices_for_session(").count(), 1);
        assert_eq!(code.matches(".private(").count(), 1);
    }
}

#[cfg(all(test, feature = "mongodb"))]
mod bson_tests {
    use bson::{from_document, from_slice, to_document, to_vec, Document};

    use super::{PushSubscriptionKind, WebPushSubscription};

    fn subscription(kind: Option<PushSubscriptionKind>) -> WebPushSubscription {
        WebPushSubscription {
            endpoint: "e".to_string(),
            p256dh: "p".to_string(),
            auth: "a".to_string(),
            kind,
            chats_only: None,
            no_ring: None,
        }
    }

    fn preferences(chats_only: Option<bool>, no_ring: Option<bool>) -> WebPushSubscription {
        WebPushSubscription {
            chats_only,
            no_ring,
            ..subscription(None)
        }
    }

    /// Decode as a `Document` and as the raw bytes a MongoDB cursor reads
    fn decode(document: Document) -> WebPushSubscription {
        let bytes = to_vec(&document).unwrap();
        let raw: WebPushSubscription = from_slice(&bytes).unwrap();

        let decoded: WebPushSubscription = from_document(document).unwrap();
        assert_eq!(raw, decoded);
        decoded
    }

    #[test]
    fn unifiedpush_kind_round_trips_through_bson() {
        let sub = subscription(Some(PushSubscriptionKind::UnifiedPush));

        let document = to_document(&sub).unwrap();
        assert_eq!(document.get_str("kind"), Ok("unifiedpush"));
        assert_eq!(decode(document), sub);
    }

    #[test]
    fn browser_subscription_has_no_kind_key_in_bson() {
        let sub = subscription(None);

        let document = to_document(&sub).unwrap();
        assert!(!document.contains_key("kind"));
        assert_eq!(decode(document), sub);
    }

    #[test]
    fn stored_subscription_without_kind_loads_from_bson() {
        let document = doc! {
            "endpoint": "e",
            "p256dh": "p",
            "auth": "a"
        };

        assert_eq!(decode(document), subscription(None));
    }

    #[test]
    fn stored_subscription_without_preferences_loads_and_saves_without_them_in_bson() {
        // Every subscription stored before the preferences existed looks like this
        let document = doc! {
            "endpoint": "e",
            "p256dh": "p",
            "auth": "a"
        };

        let sub = decode(document);
        assert_eq!(sub.chats_only, None);
        assert_eq!(sub.no_ring, None);

        let saved = to_document(&sub).unwrap();
        assert!(!saved.contains_key("chats_only"));
        assert!(!saved.contains_key("no_ring"));
    }

    #[test]
    fn chats_only_round_trips_through_bson() {
        let sub = preferences(Some(true), None);

        let document = to_document(&sub).unwrap();
        assert_eq!(document.get_bool("chats_only"), Ok(true));
        assert!(!document.contains_key("no_ring"));
        assert_eq!(decode(document), sub);
    }

    #[test]
    fn no_ring_round_trips_through_bson() {
        let sub = preferences(None, Some(true));

        let document = to_document(&sub).unwrap();
        assert_eq!(document.get_bool("no_ring"), Ok(true));
        assert!(!document.contains_key("chats_only"));
        assert_eq!(decode(document), sub);
    }

    #[test]
    fn false_preference_is_stored_as_false_in_bson() {
        // Only an unset preference is left out; a session that turned one
        // off keeps that answer
        let sub = preferences(Some(false), Some(false));

        let document = to_document(&sub).unwrap();
        assert_eq!(document.get_bool("chats_only"), Ok(false));
        assert_eq!(document.get_bool("no_ring"), Ok(false));
        assert_eq!(decode(document), sub);
    }
}
