use super::scripts::{
    create_e2ee_retention_indexes, create_guest_indexes, create_payment_indexes,
    create_prot_indexes, create_prot_store_indexes, create_prot_tank_indexes,
    create_protected_blob_indexes, create_protected_egress_indexes,
    create_protected_server_indexes, create_protected_upload_release_indexes, create_tv_indexes,
    create_upload_session_indexes, seed_cipher_numbers_table, E2EE_DAY_COUNTERS_COLLECTION,
    LATEST_REVISION, PAYMENT_COLLECTIONS, PROTECTED_BLOB_COLLECTIONS, PROTECTED_SERVER_COLLECTIONS,
    PROTECTED_UPLOAD_RELEASES_COLLECTION, PROT_COLLECTIONS, PROT_STORE_COLLECTIONS,
    PROT_TANK_COLLECTIONS, TV_COLLECTIONS,
};

use crate::mongodb::bson::doc;
use crate::mongodb::options::CreateCollectionOptions;
use crate::MongoDb;

/// Name of the `messages` index that makes a protected-channel message's
/// client message id single-use per channel
pub(crate) const PROTECTED_NONCE_INDEX_NAME: &str = "channel_nonce_encrypted_unique";

/// The durable `cid` replay guard (docs/protected-channels-design.md 3.10,
/// W2 Decision 15): at most one message carrying `encrypted` per
/// `(channel, nonce)`, as one element of a `createIndexes` "indexes" array.
///
/// `nonce` is the message-level client message id (the ULID the AAD binds),
/// NOT `encrypted.nonce`, the AEAD nonce. Plaintext messages never carry
/// `encrypted` (it is skipped when `None`), so the partial filter leaves them
/// outside the index and their nonces unconstrained.
///
/// The one spec for this file, revision 75 and the tests, which run on
/// un-migrated databases and must build exactly this index.
pub(crate) fn protected_nonce_index() -> bson::Document {
    doc! {
        "key": {
            "channel": 1_i32,
            "nonce": 1_i32
        },
        "name": PROTECTED_NONCE_INDEX_NAME,
        "unique": true,
        "partialFilterExpression": {
            "encrypted": { "$exists": true }
        }
    }
}

/// Name of the `channel_seats` index the reconciler sweep pages active
/// seats through
pub(crate) const ACTIVE_SEATS_INDEX_NAME: &str = "active_seats_by_channel";

/// Serves the reconciler sweep that pages the channels with active seats
/// (docs/protected-channels-design.md 2.7 "S2 migration block", 6.3): an
/// active seat has no `released_at` (omitted, matched as `null`), so the
/// sweep's equality on the leading field lands on the active rows, ordered
/// by channel.
///
/// The one spec for this file, the S2 migration block and the tests.
pub(crate) fn active_seats_index() -> bson::Document {
    doc! {
        "key": {
            "released_at": 1_i32,
            "channel_id": 1_i32
        },
        "name": ACTIVE_SEATS_INDEX_NAME
    }
}

/// Name of the `mls_commits` index the Text Welcome route looks up through
pub(crate) const TEXT_WELCOME_INDEX_NAME: &str = "text_welcome_lookup";

/// Serves the Welcome route's "newest commit in this group that added this
/// device" (docs/protected-channels-design.md 2.7 "S2 migration block",
/// 7.2). `added` is an array, so this is a multikey index.
///
/// The one spec for this file, the S2 migration block and the tests.
pub(crate) fn text_welcome_index() -> bson::Document {
    doc! {
        "key": {
            "group_id": 1_i32,
            "added.device_id": 1_i32
        },
        "name": TEXT_WELCOME_INDEX_NAME
    }
}

/// Collection of E2EE device removal tombstones (multi-device plan D8)
pub(crate) const E2EE_REMOVED_DEVICES_COLLECTION: &str = "e2ee_removed_devices";

/// At most one removal tombstone per `(user_id, device_id)`, as one element
/// of a `createIndexes` "indexes" array. The composite `_id` already makes
/// the pair unique; the named index also serves the account-deletion
/// cascade, which deletes by `user_id`.
///
/// The one spec for this file and revision 77.
pub(crate) fn e2ee_removed_devices_index() -> bson::Document {
    doc! {
        "key": {
            "user_id": 1_i32,
            "device_id": 1_i32
        },
        "name": "user_device",
        "unique": true
    }
}

/// Collection of encrypted marks on direct messages, one row per channel
/// keyed by the channel id
pub(crate) const E2EE_DM_MARKS_COLLECTION: &str = "e2ee_dm_marks";

/// Name of the `e2ee_dm_marks` index on `recipients`
pub(crate) const E2EE_DM_MARKS_INDEX_NAME: &str = "recipients";

/// Serves one account's mark list and the account-deletion cascade, both
/// matching one id against the `recipients` array (a multikey index), as
/// one element of a `createIndexes` "indexes" array.
///
/// The one spec for this file and the dm-mark migration block.
pub(crate) fn e2ee_dm_marks_index() -> bson::Document {
    doc! {
        "key": {
            "recipients": 1_i32
        },
        "name": E2EE_DM_MARKS_INDEX_NAME
    }
}

/// Collection of the server-side copies of each user's synced notification
/// setting, one row per user keyed by the user id
pub(crate) const NOTIFICATION_PREFS_COLLECTION: &str = "notification_prefs";

/// The `notification_prefs` indexes: one multikey index per "all" list, so
/// the push fan-out finds who wants every message from a server or channel
/// (one `$or` branch each), as the "indexes" array of a `createIndexes`.
///
/// The one spec for this file and the notification-prefs migration block.
pub(crate) fn notification_prefs_indexes() -> Vec<bson::Document> {
    vec![
        doc! {
            "key": {
                "all_servers": 1_i32
            },
            "name": "all_servers"
        },
        doc! {
            "key": {
                "all_channels": 1_i32
            },
            "name": "all_channels"
        },
    ]
}

/// Collection of WebAuthn passkeys, one row per credential
pub(crate) const PASSKEYS_COLLECTION: &str = "passkeys";

/// The `passkeys` indexes, as the "indexes" array of a `createIndexes`.
///
/// The one spec for this file and the passkeys migration block.
pub(crate) fn passkeys_indexes() -> Vec<bson::Document> {
    vec![
        // Serves an account's passkey list, its count and the
        // account-deletion cascade.
        doc! {
            "key": {
                "user_id": 1_i32
            },
            "name": "user_id"
        },
        // ENFORCES one row per WebAuthn credential across all accounts, and
        // serves the discoverable login's lookup by credential id.
        doc! {
            "key": {
                "credential_id": 1_i32
            },
            "name": "credential_id",
            "unique": true
        },
    ]
}

/// Collection of timed (disappearing) message deadlines, one row per
/// timed message, keyed by the message id
pub(crate) const MESSAGE_EXPIRIES_COLLECTION: &str = "message_expiries";

/// The `message_expiries` indexes, as the "indexes" array of a
/// `createIndexes`. Serves the expiry task's claim (due pending rows by
/// deadline, stale claimed rows).
///
/// The one spec for this file and the message_expiries migration block.
pub(crate) fn message_expiries_indexes() -> Vec<bson::Document> {
    vec![doc! {
        "key": {
            "state": 1_i32,
            "expires_at": 1_i32
        },
        "name": "state_expires_at"
    }]
}

/// Name of the `mls_history_links` index the history-link routes read
/// through
pub(crate) const HISTORY_LINKS_INDEX_NAME: &str = "history_links_by_holder";

/// Serves the history-link fetch (one holder group's links, newest holder
/// epoch first, `before` an epoch bound) and the per-group delete and byte
/// cap sums (docs/protected-channels-design.md 2.7 "S4 migration block",
/// 2.8).
///
/// The one spec for this file, the S4 migration block and the tests.
pub(crate) fn history_links_index() -> bson::Document {
    doc! {
        "key": {
            "group_id": 1_i32,
            "epoch": -1_i32
        },
        "name": HISTORY_LINKS_INDEX_NAME
    }
}

pub async fn create_database(db: &MongoDb) {
    info!("Creating database.");
    let db = db.db();

    db.create_collection("accounts")
        .await
        .expect("Failed to create accounts collection.");

    db.create_collection("users")
        .await
        .expect("Failed to create users collection.");

    db.create_collection("channels")
        .await
        .expect("Failed to create channels collection.");

    db.create_collection("messages")
        .await
        .expect("Failed to create messages collection.");

    db.create_collection("servers")
        .await
        .expect("Failed to create servers collection.");

    db.create_collection("server_members")
        .await
        .expect("Failed to create server_members collection.");

    db.create_collection("server_bans")
        .await
        .expect("Failed to create server_bans collection.");

    db.create_collection("channel_invites")
        .await
        .expect("Failed to create channel_invites collection.");

    db.create_collection("channel_unreads")
        .await
        .expect("Failed to create channel_unreads collection.");

    db.create_collection("channel_webhooks")
        .await
        .expect("Failed to create channel_webhooks collection.");

    db.create_collection("calendar_events")
        .await
        .expect("Failed to create calendar_events collection.");

    db.create_collection("event_rsvps")
        .await
        .expect("Failed to create event_rsvps collection.");

    db.create_collection("event_reminders_sent")
        .await
        .expect("Failed to create event_reminders_sent collection.");

    db.create_collection("migrations")
        .await
        .expect("Failed to create migrations collection.");

    db.create_collection("attachments")
        .await
        .expect("Failed to create attachments collection.");

    db.create_collection("attachment_hashes")
        .await
        .expect("Failed to create attachment_hashes collection.");

    db.create_collection("user_settings")
        .await
        .expect("Failed to create user_settings collection.");

    db.create_collection("policy_changes")
        .await
        .expect("Failed to create policy_changes collection.");

    db.create_collection("safety_reports")
        .await
        .expect("Failed to create safety_reports collection.");

    db.create_collection("safety_snapshots")
        .await
        .expect("Failed to create safety_snapshots collection.");

    db.create_collection("safety_strikes")
        .await
        .expect("Failed to create safety_strikes collection.");

    db.create_collection("bots")
        .await
        .expect("Failed to create bots collection.");

    db.create_collection("ratelimit_events")
        .await
        .expect("Failed to create ratelimit_events collection.");

    db.create_collection("pubsub")
        .with_options(
            CreateCollectionOptions::builder()
                .capped(true)
                .size(1_000_000)
                .build(),
        )
        .await
        .expect("Failed to create pubsub collection.");

    db.create_collection("sessions")
        .await
        .expect("Failed to create sessions collection.");

    db.create_collection("account_invites")
        .await
        .expect("Failed to create account_invites collection.");

    db.create_collection("mfa_tickets")
        .await
        .expect("Failed to create mfa_tickets collection.");

    db.create_collection("e2ee_identity")
        .await
        .expect("Failed to create e2ee_identity collection.");

    db.create_collection("e2ee_prekeys")
        .await
        .expect("Failed to create e2ee_prekeys collection.");

    db.create_collection("e2ee_queue")
        .await
        .expect("Failed to create e2ee_queue collection.");

    db.create_collection(E2EE_REMOVED_DEVICES_COLLECTION)
        .await
        .expect("Failed to create e2ee_removed_devices collection.");

    db.create_collection(E2EE_DM_MARKS_COLLECTION)
        .await
        .expect("Failed to create e2ee_dm_marks collection.");

    db.create_collection(NOTIFICATION_PREFS_COLLECTION)
        .await
        .expect("Failed to create notification_prefs collection.");

    db.create_collection(PASSKEYS_COLLECTION)
        .await
        .expect("Failed to create passkeys collection.");

    db.create_collection(MESSAGE_EXPIRIES_COLLECTION)
        .await
        .expect("Failed to create message_expiries collection.");

    db.create_collection("mls_key_packages")
        .await
        .expect("Failed to create mls_key_packages collection.");

    db.create_collection("mls_groups")
        .await
        .expect("Failed to create mls_groups collection.");

    db.create_collection("mls_commits")
        .await
        .expect("Failed to create mls_commits collection.");

    db.create_collection("mls_join_intents")
        .await
        .expect("Failed to create mls_join_intents collection.");

    db.create_collection("mls_history_links")
        .await
        .expect("Failed to create mls_history_links collection.");

    db.create_collection("thread_members")
        .await
        .expect("Failed to create thread_members collection.");

    db.create_collection("application_commands")
        .await
        .expect("Failed to create application_commands collection.");

    db.create_collection("interactions")
        .await
        .expect("Failed to create interactions collection.");

    db.create_collection("polls")
        .await
        .expect("Failed to create polls collection.");

    db.create_collection("poll_votes")
        .await
        .expect("Failed to create poll_votes collection.");

    db.create_collection("softres_sheets")
        .await
        .expect("Failed to create softres_sheets collection.");

    db.create_collection("softres_reserves")
        .await
        .expect("Failed to create softres_reserves collection.");

    db.create_collection("remote_control_audit")
        .await
        .expect("Failed to create remote_control_audit collection.");

    db.create_collection("scheduled_messages")
        .await
        .expect("Failed to create scheduled_messages collection.");

    db.create_collection("channel_follows")
        .await
        .expect("Failed to create channel_follows collection.");

    db.create_collection("sounds")
        .await
        .expect("Failed to create sounds collection.");

    db.create_collection("user_stream_connections")
        .await
        .expect("Failed to create user_stream_connections collection.");

    db.create_collection("user_respect")
        .await
        .expect("Failed to create user_respect collection.");

    db.create_collection("server_boosts")
        .await
        .expect("Failed to create server_boosts collection.");

    db.create_collection("discord_import_jobs")
        .await
        .expect("Failed to create discord_import_jobs collection.");

    db.create_collection("referrals")
        .await
        .expect("Failed to create referrals collection.");

    db.create_collection("referral_codes")
        .await
        .expect("Failed to create referral_codes collection.");

    db.create_collection("donations")
        .await
        .expect("Failed to create donations collection.");

    db.create_collection("donation_claim_codes")
        .await
        .expect("Failed to create donation_claim_codes collection.");

    db.create_collection("server_audit_log")
        .await
        .expect("Failed to create server_audit_log collection.");

    // Payments + Cipher (revision 74).
    for collection in PAYMENT_COLLECTIONS {
        db.create_collection(collection)
            .await
            .unwrap_or_else(|error| panic!("Failed to create {collection} collection: {error}"));
    }

    db.create_collection("channel_entitlements")
        .await
        .expect("Failed to create channel_entitlements collection.");

    db.create_collection("channel_seats")
        .await
        .expect("Failed to create channel_seats collection.");

    db.create_collection("channel_seat_lists")
        .await
        .expect("Failed to create channel_seat_lists collection.");

    // Keyed by `_id` (the server id) only (revision 80).
    db.create_collection("server_legal_holds")
        .await
        .expect("Failed to create server_legal_holds collection.");

    // Keyed by `_id` (the channel id) only (revision 80).
    db.create_collection("history_wipe_leases")
        .await
        .expect("Failed to create history_wipe_leases collection.");
    // Prot wallet ledger (revision 76).
    for collection in PROT_COLLECTIONS {
        db.create_collection(collection)
            .await
            .unwrap_or_else(|error| panic!("Failed to create {collection} collection: {error}"));
    }
    // Prot fuel tanks (revision 79).
    for collection in PROT_TANK_COLLECTIONS {
        db.create_collection(collection)
            .await
            .unwrap_or_else(|error| panic!("Failed to create {collection} collection: {error}"));
    }
    // Prot in-app purchases (revision 81).
    for collection in PROT_STORE_COLLECTIONS {
        db.create_collection(collection)
            .await
            .unwrap_or_else(|error| panic!("Failed to create {collection} collection: {error}"));
    }
    // Protected channel files (revision 83).
    for collection in PROTECTED_BLOB_COLLECTIONS {
        db.create_collection(collection)
            .await
            .unwrap_or_else(|error| panic!("Failed to create {collection} collection: {error}"));
    }
    // Chunked protected upload release counters (revision 88).
    db.create_collection(PROTECTED_UPLOAD_RELEASES_COLLECTION)
        .await
        .expect("Failed to create protected_upload_releases collection.");
    // Daily E2EE attachment counters (revision 89).
    db.create_collection(E2EE_DAY_COUNTERS_COLLECTION)
        .await
        .expect("Failed to create e2ee_day_counters collection.");
    // Protected servers (revision 92).
    for collection in PROTECTED_SERVER_COLLECTIONS {
        db.create_collection(collection)
            .await
            .unwrap_or_else(|error| panic!("Failed to create {collection} collection: {error}"));
    }
    // Sloga TV (revision 91).
    for collection in TV_COLLECTIONS {
        db.create_collection(collection)
            .await
            .unwrap_or_else(|error| panic!("Failed to create {collection} collection: {error}"));
    }

    db.run_command(doc! {
        "createIndexes": "users",
        "indexes": [
            {
                "key": {
                    "username": 1_i32
                },
                "name": "username",
                "unique": false,
                "collation": {
                    "locale": "en",
                    "strength": 2_i32
                }
            },
            {
                "key": {
                    "username": 1_i32,
                    "discriminator": 1_i32
                },
                "name": "username_discriminator",
                "unique": true,
                "collation": {
                    "locale": "en",
                    "strength": 2_i32
                }
            }
        ]
    })
    .await
    .expect("Failed to create username index.");

    db.run_command(doc! {
        "createIndexes": "messages",
        "indexes": [
            {
                "key": {
                    "content": "text"
                },
                "name": "content"
            },
            {
                "key": {
                    "channel": 1_i32,
                    "_id": 1_i32
                },
                "name": "channel_id_compound"
            },
            {
                "key": {
                    "author": 1_i32
                },
                "name": "author"
            },
            {
                "key": {
                    "channel": 1_i32,
                    "pinned": 1_i32
                },
                "name": "channel_pinned_compound"
            },
            // ENFORCES one protected-channel message per (channel, nonce).
            protected_nonce_index(),
        ]
    })
    .await
    .expect("Failed to create message index.");

    db.run_command(doc! {
        "createIndexes": "channel_unreads",
        "indexes": [
            {
                "key": {
                    "_id.channel": 1_i32,
                    "_id.user": 1_i32,
                },
                "name": "compound_id"
            },
            {
                "key": {
                    "_id.user": 1_i32,
                },
                "name": "user_id"
            }
        ]
    })
    .await
    .expect("Failed to create channel_unreads index.");

    db.run_command(doc! {
        "createIndexes": "thread_members",
        "indexes": [
            // Serves member-list fetches and thread-deletion cascades.
            {
                "key": {
                    "_id.thread": 1_i32,
                },
                "name": "thread"
            },
            // Serves "which threads has this user joined" (Ready assembly).
            {
                "key": {
                    "_id.user": 1_i32,
                },
                "name": "user"
            }
        ]
    })
    .await
    .expect("Failed to create thread_members index.");

    db.run_command(doc! {
        "createIndexes": "application_commands",
        "indexes": [
            // Uniqueness backstop for the (bot, scope, name) triple.
            {
                "key": {
                    "bot_id": 1_i32,
                    "server": 1_i32,
                    "name": 1_i32
                },
                "name": "bot_scope_name",
                "unique": true
            },
            // Serves the per-channel command picker.
            {
                "key": {
                    "server": 1_i32
                },
                "name": "server"
            }
        ]
    })
    .await
    .expect("Failed to create application_commands index.");

    db.run_command(doc! {
        "createIndexes": "interactions",
        "indexes": [
            // Serves the bot-deletion cascade; expiry cleanup deletes by
            // _id range (ULID clock) so the primary index covers it.
            {
                "key": {
                    "bot_id": 1_i32
                },
                "name": "bot_id"
            }
        ]
    })
    .await
    .expect("Failed to create interactions index.");

    db.run_command(doc! {
        "createIndexes": "polls",
        "indexes": [
            // One poll per message; serves the message-deletion cascade.
            {
                "key": {
                    "message": 1_i32
                },
                "name": "message",
                "unique": true
            },
            // Serves the crond expiry scan (open polls past their expiry).
            {
                "key": {
                    "closed": 1_i32,
                    "expires_at": 1_i32
                },
                "name": "closed_expires"
            },
            // Serves the channel-deletion cascade.
            {
                "key": {
                    "channel": 1_i32
                },
                "name": "channel"
            }
        ]
    })
    .await
    .expect("Failed to create polls index.");

    db.run_command(doc! {
        "createIndexes": "poll_votes",
        "indexes": [
            // Multikey (answer_ids is an array): serves the author-gated
            // voters-per-answer listing and the recount-at-close fetch.
            {
                "key": {
                    "poll": 1_i32,
                    "answer_ids": 1_i32
                },
                "name": "poll_answers"
            },
            // Serves the channel-deletion cascade.
            {
                "key": {
                    "channel": 1_i32
                },
                "name": "channel"
            }
        ]
    })
    .await
    .expect("Failed to create poll_votes index.");

    db.run_command(doc! {
        "createIndexes": "softres_sheets",
        "indexes": [
            // One sheet per message; serves the message-deletion cascade.
            {
                "key": {
                    "message": 1_i32
                },
                "name": "message",
                "unique": true
            },
            // Enforces one sheet per calendar event (the create route's
            // check is a TOCTOU; the race's loser fails here and is
            // mapped to SoftResEventAlreadyLinked). Sparse: un-linked
            // sheets have NO event field.
            {
                "key": {
                    "event": 1_i32
                },
                "name": "event",
                "unique": true,
                "sparse": true
            },
            // Serves the channel-deletion cascade.
            {
                "key": {
                    "channel": 1_i32
                },
                "name": "channel"
            },
            // Serves the server-deletion cascade. Sparse: DM/group sheets
            // have NO server field.
            {
                "key": {
                    "server": 1_i32
                },
                "name": "server",
                "sparse": true
            }
        ]
    })
    .await
    .expect("Failed to create softres_sheets index.");

    db.run_command(doc! {
        "createIndexes": "softres_reserves",
        "indexes": [
            // Serves the full-sheet fetch (render/export).
            {
                "key": {
                    "sheet": 1_i32
                },
                "name": "sheet"
            },
            // Multikey (items is an array): serves the per-item cap count.
            {
                "key": {
                    "sheet": 1_i32,
                    "items": 1_i32
                },
                "name": "sheet_items"
            },
            // Serves the channel-deletion cascade.
            {
                "key": {
                    "channel": 1_i32
                },
                "name": "channel"
            }
        ]
    })
    .await
    .expect("Failed to create softres_reserves index.");

    db.run_command(doc! {
        "createIndexes": "scheduled_messages",
        "indexes": [
            // Serves the crond due-delivery scan (pending rows past their
            // instant) and the retention sweep.
            {
                "key": {
                    "status": 1_i32,
                    "scheduled_at": 1_i32
                },
                "name": "status_scheduled_at"
            },
            // Serves the author-scoped pending list and the pending caps.
            {
                "key": {
                    "author": 1_i32,
                    "channel": 1_i32
                },
                "name": "author_channel"
            },
            // Serves the channel-deletion cascade.
            {
                "key": {
                    "channel": 1_i32
                },
                "name": "channel"
            }
        ]
    })
    .await
    .expect("Failed to create scheduled_messages index.");

    db.run_command(doc! {
        "createIndexes": "channel_follows",
        "indexes": [
            // Unique (source, target) makes follows idempotent AND serves the
            // follower-list + publish fan-out (source prefix).
            {
                "key": {
                    "source_channel": 1_i32,
                    "target_channel": 1_i32
                },
                "name": "source_target",
                "unique": true
            },
            // Serves target-side cleanup on channel deletion.
            {
                "key": {
                    "target_channel": 1_i32
                },
                "name": "target_channel"
            },
            // Serves the webhook-deletion unfollow hook.
            {
                "key": {
                    "webhook_id": 1_i32
                },
                "name": "webhook_id"
            }
        ]
    })
    .await
    .expect("Failed to create channel_follows index.");

    db.run_command(doc! {
        "createIndexes": "user_respect",
        "indexes": [
            // ENFORCES one entry per (target, author) pair; also serves the
            // wall fetch via the target prefix. MUST stay identical to the
            // copies in scripts.rs (revision 69) and the user_respect ops
            // tests.
            {
                "key": {
                    "target_id": 1_i32,
                    "author_id": 1_i32
                },
                "name": "target_author",
                "unique": true
            },
            // Serves the account-deletion cascade's author side and the
            // block cascade.
            {
                "key": {
                    "author_id": 1_i32
                },
                "name": "author"
            }
        ]
    })
    .await
    .expect("Failed to create user_respect index.");

    db.run_command(doc! {
        "createIndexes": "sounds",
        "indexes": [
            // Serves the per-server sound listing (settings + picker).
            {
                "key": {
                    "server_id": 1_i32
                },
                "name": "server_id"
            }
        ]
    })
    .await
    .expect("Failed to create sounds index.");

    db.run_command(doc! {
        "createIndexes": "user_stream_connections",
        "indexes": [
            // Serves per-user fetch/sync/unlink + deletion cascade.
            {
                "key": {
                    "user_id": 1_i32
                },
                "name": "user_id"
            },
            // Serves the live-status poller's per-platform scan.
            {
                "key": {
                    "platform": 1_i32
                },
                "name": "platform"
            }
        ]
    })
    .await
    .expect("Failed to create user_stream_connections index.");

    db.run_command(doc! {
        "createIndexes": "server_boosts",
        "indexes": [
            // Serves inventory fetch/count + account-deletion cascade.
            {
                "key": {
                    "user_id": 1_i32
                },
                "name": "user_id"
            },
            // Serves per-server counts/lists + deletion cascade.
            // Sparse: unallocated slots have NO server_id field.
            {
                "key": {
                    "server_id": 1_i32
                },
                "name": "server_id",
                "sparse": true
            },
            // Serves the crond expiry sweep ($lte scan). Sparse:
            // permanent slots have NO expires_at field.
            {
                "key": {
                    "expires_at": 1_i32
                },
                "name": "expires_at",
                "sparse": true
            }
        ]
    })
    .await
    .expect("Failed to create server_boosts index.");

    db.run_command(doc! {
        "createIndexes": "channel_entitlements",
        "indexes": [
            // ENFORCES at most one entitlement per channel.
            {
                "key": {
                    "channel_id": 1_i32
                },
                "name": "channel_id",
                "unique": true
            }
        ]
    })
    .await
    .expect("Failed to create channel_entitlements index.");

    db.run_command(doc! {
        "createIndexes": "channel_seats",
        "indexes": [
            // Serves the per-channel seat count and listing.
            {
                "key": {
                    "channel_id": 1_i32
                },
                "name": "channel_id"
            },
            // Serves per-user seat lookups and cascades.
            {
                "key": {
                    "user_id": 1_i32
                },
                "name": "user_id"
            },
            // Serves the reconciler sweep over active seats (S2).
            active_seats_index(),
        ]
    })
    .await
    .expect("Failed to create channel_seats index.");

    // channel_seat_lists is keyed by `_id` (the channel id) only.

    db.run_command(doc! {
        "createIndexes": "discord_import_jobs",
        "indexes": [
            // ENFORCES one active import per user; delta's read-then-insert
            // check is a TOCTOU on its own. Partial, so only non-terminal
            // rows are constrained and a user's finished imports never block
            // a new one. `insert_discord_import_job` maps the resulting
            // 11000 to ImportAlreadyInProgress.
            // NB: $in inside partialFilterExpression needs MongoDB 6.0+.
            {
                "key": {
                    "user_id": 1_i32
                },
                "name": "active_user_id",
                "unique": true,
                "partialFilterExpression": {
                    "status": { "$in": ["Queued", "Running"] }
                }
            },
            // Serves user-scoped lookups over terminal rows too.
            {
                "key": {
                    "user_id": 1_i32
                },
                "name": "user_id"
            },
            // Serves the claim worker's Queued pick and the sweeper's
            // non-terminal + stale-heartbeat scan.
            {
                "key": {
                    "status": 1_i32
                },
                "name": "status"
            }
        ]
    })
    .await
    .expect("Failed to create discord_import_jobs index.");

    // Referrals and donation perks. Every spec below MUST stay identical to
    // the copies in scripts.rs (revision 71).
    db.run_command(doc! {
        "createIndexes": "referrals",
        "indexes": [
            // Serves the per-referrer listing and counts by status.
            {
                "key": {
                    "referrer": 1_i32,
                    "status": 1_i32
                },
                "name": "referrer_status"
            },
            // Serves scans over all referrals in a given status.
            {
                "key": {
                    "status": 1_i32
                },
                "name": "status"
            }
        ]
    })
    .await
    .expect("Failed to create referrals index.");

    db.run_command(doc! {
        "createIndexes": "referral_codes",
        "indexes": [
            // ENFORCES one referral code per user.
            {
                "key": {
                    "user": 1_i32
                },
                "name": "user",
                "unique": true
            }
        ]
    })
    .await
    .expect("Failed to create referral_codes index.");

    db.run_command(doc! {
        "createIndexes": "donations",
        "indexes": [
            // ENFORCES one donation row per webhook message_id, so a
            // redelivered webhook cannot be recorded twice.
            {
                "key": {
                    "message_id": 1_i32
                },
                "name": "message_id",
                "unique": true
            },
            // Serves per-user donation lookups and the deletion cascade.
            {
                "key": {
                    "user": 1_i32
                },
                "name": "user"
            },
            // Serves payer matching. Sparse: rows without a payer HMAC have
            // NO payer_hmac field.
            {
                "key": {
                    "payer_hmac": 1_i32
                },
                "name": "payer_hmac",
                "sparse": true
            }
        ]
    })
    .await
    .expect("Failed to create donations index.");

    db.run_command(doc! {
        "createIndexes": "donation_claim_codes",
        "indexes": [
            // Serves per-user claim code lookups and the deletion cascade.
            {
                "key": {
                    "user": 1_i32
                },
                "name": "user"
            }
        ]
    })
    .await
    .expect("Failed to create donation_claim_codes index.");

    db.run_command(doc! {
        "createIndexes": "users",
        "indexes": [
            // All sparse: most users carry none of these fields.
            {
                "key": {
                    "supporter.payer_hmacs": 1_i32
                },
                "name": "supporter.payer_hmacs",
                "sparse": true
            },
            {
                "key": {
                    "referral_pending": 1_i32
                },
                "name": "referral_pending",
                "sparse": true
            },
            {
                "key": {
                    "welcomed_at": 1_i32
                },
                "name": "welcomed_at",
                "sparse": true
            },
            {
                "key": {
                    "supporter.monthly_until": 1_i32
                },
                "name": "supporter.monthly_until",
                "sparse": true
            },
            {
                "key": {
                    "referral_count": 1_i32
                },
                "name": "referral_count",
                "sparse": true
            }
        ]
    })
    .await
    .expect("Failed to create users referral and supporter indexes.");

    db.run_command(doc! {
        "createIndexes": "servers",
        "indexes": [
            // Serves the public /discover/servers listing. Sparse boolean:
            // false is an absent field; queries match {"discoverable": true}.
            {
                "key": {
                    "discoverable": 1_i32
                },
                "name": "discoverable"
            },
            // Serves the privileged /discover/requests queue.
            {
                "key": {
                    "discovery_requested": 1_i32
                },
                "name": "discovery_requested"
            }
        ]
    })
    .await
    .expect("Failed to create servers discovery indexes.");

    db.run_command(doc! {
        "createIndexes": "channels",
        "indexes": [
            // Serves the per-channel threads list, the active-thread cap and
            // the crond auto-archive scan.
            {
                "key": {
                    "channel_type": 1_i32,
                    "parent_channel": 1_i32,
                    "archived": 1_i32,
                },
                "name": "thread_parent_archived"
            }
        ]
    })
    .await
    .expect("Failed to create channels thread index.");

    db.run_command(doc! {
        "createIndexes": "server_members",
        "indexes": [
            {
                "key": {
                    "_id.server": 1_i32,
                    "_id.user": 1_i32,
                },
                "name": "compound_id"
            },
            {
                "key": {
                    "_id.user": 1_i32,
                },
                "name": "user_id"
            }
        ]
    })
    .await
    .expect("Failed to create server_members index.");

    db.run_command(doc! {
        "createIndexes": "attachments",
        "indexes": [
            {
                "key": {
                    "hash": 1_i32
                },
                "name": "hash"
            },
            {
                "key": {
                    "used_for.id": 1_i32
                },
                "name": "used_for_id"
            }
        ]
    })
    .await
    .expect("Failed to create attachments index.");

    db.run_command(doc! {
        "createIndexes": "attachment_hashes",
        "indexes": [
            {
                "key": {
                    "processed_hash": 1_i32
                },
                "name": "processed_hash"
            }
        ]
    })
    .await
    .expect("Failed to create attachment_hashes index.");

    db.collection("migrations")
        .insert_one(doc! {
            "_id": 0_i32,
            "revision": LATEST_REVISION
        })
        .await
        .expect("Failed to save migration info.");

    db.run_command(doc! {
        "createIndexes": "ratelimit_events",
        "indexes": [
            {
                "key": {
                    "_id": 1_i32,
                    "target_id": 1_i32,
                    "event_type": 1_i32,
                },
                "name": "compound_key"
            }
        ]
    })
    .await
    .expect("Failed to create ratelimit_events index.");

    db.run_command(doc! {
        "createIndexes": "accounts",
        "indexes": [
            {
                "key": {
                    "email": 1
                },
                "name": "email",
                "unique": true,
                "collation": {
                    "locale": "en",
                    "strength": 2
                }
            },
            {
                "key": {
                    "email_normalised": 1
                },
                "name": "email_normalised",
                "unique": true,
                "collation": {
                    "locale": "en",
                    "strength": 2
                }
            },
            {
                "key": {
                    "verification.token": 1
                },
                "name": "email_verification"
            },
            {
                "key": {
                    "password_reset.token": 1
                },
                "name": "password_reset"
            },
            {
                "key": {
                    "deletion.token": 1
                },
                "name": "account_deletion"
            }
        ]
    })
    .await
    .unwrap();

    db.run_command(doc! {
        "createIndexes": "sessions",
        "indexes": [
            {
                "key": {
                    "token": 1
                },
                "name": "token",
                "unique": true
            },
            {
                "key": {
                    "user_id": 1
                },
                "name": "user_id"
            }
        ]
    })
    .await
    .unwrap();

    db.run_command(doc! {
        "createIndexes": "mfa_tickets",
        "indexes": [
            {
                "key": {
                    "token": 1
                },
                "name": "token",
                "unique": true
            }
        ]
    })
    .await
    .unwrap();

    db.run_command(doc! {
        "createIndexes": "e2ee_identity",
        "indexes": [
            {
                "key": {
                    "user_id": 1,
                    "device_id": 1
                },
                "name": "user_device",
                "unique": true
            }
        ]
    })
    .await
    .unwrap();

    db.run_command(doc! {
        "createIndexes": "e2ee_prekeys",
        "indexes": [
            {
                "key": {
                    "user_id": 1,
                    "device_id": 1
                },
                "name": "user_device"
            }
        ]
    })
    .await
    .unwrap();

    db.run_command(doc! {
        "createIndexes": "e2ee_queue",
        "indexes": [
            {
                "key": {
                    "recipient_user_id": 1,
                    "recipient_device_id": 1,
                    "_id": 1
                },
                "name": "recipient_compound"
            }
        ]
    })
    .await
    .unwrap();

    // The same spec revision 77 builds
    db.run_command(doc! {
        "createIndexes": E2EE_REMOVED_DEVICES_COLLECTION,
        "indexes": [e2ee_removed_devices_index()]
    })
    .await
    .expect("Failed to create e2ee_removed_devices index.");

    // The same spec the dm-mark migration block builds
    db.run_command(doc! {
        "createIndexes": E2EE_DM_MARKS_COLLECTION,
        "indexes": [e2ee_dm_marks_index()]
    })
    .await
    .expect("Failed to create e2ee_dm_marks recipients index.");

    // The same specs the notification-prefs migration block builds
    db.run_command(doc! {
        "createIndexes": NOTIFICATION_PREFS_COLLECTION,
        "indexes": notification_prefs_indexes()
    })
    .await
    .expect("Failed to create notification_prefs indexes.");

    // The same spec the passkeys migration block builds
    db.run_command(doc! {
        "createIndexes": PASSKEYS_COLLECTION,
        "indexes": passkeys_indexes()
    })
    .await
    .expect("Failed to create passkeys indexes.");

    // The same spec the message_expiries migration block builds
    db.run_command(doc! {
        "createIndexes": MESSAGE_EXPIRIES_COLLECTION,
        "indexes": message_expiries_indexes()
    })
    .await
    .expect("Failed to create message_expiries indexes.");

    db.run_command(doc! {
        "createIndexes": "calendar_events",
        "indexes": [
            {
                "key": {
                    "server": 1_i32,
                    "series_end": 1_i32,
                },
                "name": "server_series_end"
            },
            {
                "key": {
                    "server": 1_i32,
                    "start": 1_i32,
                },
                "name": "server_start"
            },
            // Global (server-agnostic) bound for crond's cross-server reminder scan,
            // which filters on series_end/start without a server prefix (design §9).
            {
                "key": {
                    "series_end": 1_i32,
                },
                "name": "series_end_global"
            }
        ]
    })
    .await
    .expect("Failed to create calendar_events index.");

    db.run_command(doc! {
        "createIndexes": "event_rsvps",
        "indexes": [
            {
                "key": {
                    "_id.event": 1_i32,
                },
                "name": "event_id"
            },
            {
                "key": {
                    "_id.user": 1_i32,
                },
                "name": "user_id"
            }
        ]
    })
    .await
    .expect("Failed to create event_rsvps index.");

    db.run_command(doc! {
        "createIndexes": "event_reminders_sent",
        "indexes": [
            // Serves the reminder retention sweep (delete markers by occurrence).
            {
                "key": {
                    "_id.occurrence": 1_i32,
                },
                "name": "occurrence"
            }
        ]
    })
    .await
    .expect("Failed to create event_reminders_sent index.");

    db.run_command(doc! {
        "createIndexes": "mls_key_packages",
        "indexes": [
            // Serves count/consume/replace (consume filters on last_resort)
            {
                "key": {
                    "user_id": 1_i32,
                    "device_id": 1_i32,
                    "last_resort": 1_i32
                },
                "name": "user_device_last_resort"
            },
            // Serves the hourly expiry sweep
            {
                "key": {
                    "expires_at": 1_i32
                },
                "name": "expires_at"
            }
        ]
    })
    .await
    .expect("Failed to create mls_key_packages index.");

    db.run_command(doc! {
        "createIndexes": "mls_groups",
        "indexes": [
            // The channel-scoped create-race arbitration (media-E2EE plan
            // §1.2/A5): at most ONE open group per channel PER KIND (Call,
            // Text; protected-channels design 2.5, 2.7); racing creators are
            // settled by this partial unique index, never by group_id
            // (racing creators derive DIFFERENT group ids). Fresh databases
            // never had the old per-channel `open_channel_group` index;
            // revision 75 replaces it on existing ones.
            {
                "key": {
                    "channel_id": 1_i32,
                    "kind": 1_i32
                },
                "name": "open_channel_kind_group",
                "unique": true,
                "partialFilterExpression": { "open": true }
            }
        ]
    })
    .await
    .expect("Failed to create mls_groups index.");

    db.run_command(doc! {
        "createIndexes": "mls_commits",
        "indexes": [
            // Serves the gap refetch (epoch range scan per group)
            {
                "key": {
                    "group_id": 1_i32,
                    "epoch": 1_i32
                },
                "name": "group_epoch"
            },
            // Serves the Text Welcome lookup (S2).
            text_welcome_index(),
        ]
    })
    .await
    .expect("Failed to create mls_commits index.");

    db.run_command(doc! {
        "createIndexes": "mls_join_intents",
        "indexes": [
            // Serves the group sweep's cascade delete
            {
                "key": {
                    "group_id": 1_i32
                },
                "name": "group_id"
            }
        ]
    })
    .await
    .expect("Failed to create mls_join_intents index.");

    db.run_command(doc! {
        "createIndexes": "mls_history_links",
        "indexes": [
            // Serves the history-link fetch, delete and byte caps (S4).
            history_links_index(),
        ]
    })
    .await
    .expect("Failed to create mls_history_links index.");

    db.run_command(doc! {
        "createIndexes": "remote_control_audit",
        "indexes": [
            // Serves per-channel audit review, newest first (the _id ULID
            // is chronological but created_at is the documented axis).
            {
                "key": {
                    "channel_id": 1_i32,
                    "created_at": 1_i32
                },
                "name": "channel_created"
            },
            // Serves the abuse lookup — rows pivoted on the account that
            // was (or would have been) given control.
            {
                "key": {
                    "controller_id": 1_i32,
                    "created_at": 1_i32
                },
                "name": "controller"
            }
        ]
    })
    .await
    .expect("Failed to create remote_control_audit index.");

    // Server audit log. Every spec below MUST stay identical to the copies in
    // scripts.rs (revision 73).
    db.run_command(doc! {
        "createIndexes": "server_audit_log",
        "indexes": [
            // Serves the newest-first page of one server's log.
            {
                "key": {
                    "server": 1_i32,
                    "_id": -1_i32
                },
                "name": "server_id_desc"
            },
            // Serves the `user` (actor) filter.
            {
                "key": {
                    "server": 1_i32,
                    "actor": 1_i32,
                    "_id": -1_i32
                },
                "name": "server_actor_id_desc"
            },
            // Serves the `action` filter.
            {
                "key": {
                    "server": 1_i32,
                    "action": 1_i32,
                    "_id": -1_i32
                },
                "name": "server_action_id_desc"
            }
        ]
    })
    .await
    .expect("Failed to create server_audit_log index.");

    // Payments + Cipher. The same helpers revision 74 runs, so the index
    // specs and the seed cannot drift from scripts.rs.
    create_payment_indexes(&db)
        .await
        .expect("Failed to create payments indexes.");

    seed_cipher_numbers_table(&db)
        .await
        .expect("Failed to seed cipher_numbers.");

    // Prot. The same helper revision 76 runs.
    create_prot_indexes(&db)
        .await
        .expect("Failed to create Prot indexes.");

    // Prot fuel tanks. The same helper revision 79 runs.
    create_prot_tank_indexes(&db)
        .await
        .expect("Failed to create Prot tank indexes.");

    // Prot in-app purchases. The same helper revision 81 runs.
    create_prot_store_indexes(&db)
        .await
        .expect("Failed to create Prot store indexes.");

    // Protected channel files and their egress counters. The same helpers
    // revision 83 runs.
    create_protected_blob_indexes(&db)
        .await
        .expect("Failed to create protected channel blob indexes.");

    create_protected_egress_indexes(&db)
        .await
        .expect("Failed to create protected channel egress indexes.");

    // Chunked upload sessions (revision 88): the release counters with their
    // TTL index, and the session path index the multipart sweep reads.
    create_protected_upload_release_indexes(&db)
        .await
        .expect("Failed to create protected upload release indexes.");

    create_upload_session_indexes(&db)
        .await
        .expect("Failed to create upload session indexes.");

    // Phase 4 slice 3 (revision 89): the day counters' TTL index, the
    // chunked indexes on e2ee_blobs and the reaper indexes on
    // upload_sessions. The same helper the migration runs.
    create_e2ee_retention_indexes(&db)
        .await
        .expect("Failed to create the e2ee retention indexes.");

    // Guest accounts. The same helper revision 86 runs: two sparse indexes
    // on `users`, beside the ones created above.
    create_guest_indexes(&db)
        .await
        .expect("Failed to create guest indexes.");

    // Protected servers (revision 92). The same helper the migration runs.
    create_protected_server_indexes(&db)
        .await
        .expect("Failed to create Protected server indexes.");

    // Sloga TV (revision 91). The same helper the migration runs.
    create_tv_indexes(&db)
        .await
        .expect("Failed to create Sloga TV indexes.");

    info!("Created database.");
}
