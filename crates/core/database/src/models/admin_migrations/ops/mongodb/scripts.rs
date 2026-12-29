use std::{
    collections::{HashMap, HashSet},
    ops::BitXor,
    time::Duration,
};

use crate::{
    mongodb::{
        bson::{doc, from_bson, from_document, to_document, Bson, DateTime, Document},
        options::FindOptions,
    },
    AbstractServers, Invite, MongoDb, User, DISCRIMINATOR_SEARCH_SPACE,
};
use bson::{oid::ObjectId, to_bson};
use futures::StreamExt;
use iso8601_timestamp::Timestamp;
use rand::seq::SliceRandom;
use revolt_permissions::{ChannelPermission, DEFAULT_WEBHOOK_PERMISSIONS};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Serialize, Deserialize)]
struct MigrationInfo {
    _id: i32,
    revision: i32,
}

pub const LATEST_REVISION: i32 = 92; // MUST BE +1 to last migration

pub async fn migrate_database(db: &MongoDb) {
    let migrations = db.col::<Document>("migrations");
    let data = migrations
        .find_one(doc! {})
        .await
        .expect("Failed to fetch migration data.");

    if let Some(doc) = data {
        let info: MigrationInfo =
            from_document(doc).expect("Failed to read migration information.");

        let revision = run_migrations(db, info.revision).await;

        migrations
            .update_one(
                doc! {
                    "_id": info._id
                },
                doc! {
                    "$set": {
                        "revision": revision
                    }
                },
            )
            .await
            .expect("Failed to commit migration information.");

        info!("Migration complete. Currently at revision {}.", revision);
    } else {
        panic!("Database was configured incorrectly, possibly because initalization failed.")
    }
}

pub async fn run_migrations(db: &MongoDb, revision: i32) -> i32 {
    info!("Starting database migration.");

    if revision <= 0 {
        info!("Running migration [revision 0]: Test migration system.");
    }

    if revision <= 1 {
        info!("Running migration [revision 1 / 2021-04-24]: Migrate to Autumn v1.0.0.");

        let messages = db.col::<Document>("messages");
        let attachments = db.col::<Document>("attachments");

        messages
            .update_many(
                doc! { "attachment": { "$exists": 1_i32 } },
                doc! { "$set": { "attachment.tag": "attachments", "attachment.size": 0_i32 } },
            )
            .await
            .expect("Failed to update messages.");

        attachments
            .update_many(
                doc! {},
                doc! { "$set": { "tag": "attachments", "size": 0_i32 } },
            )
            .await
            .expect("Failed to update attachments.");
    }

    if revision <= 2 {
        info!("Running migration [revision 2 / 2021-05-08]: Add servers collection.");

        db.db()
            .create_collection("servers")
            .await
            .expect("Failed to create servers collection.");
    }

    if revision <= 3 {
        info!("Running migration [revision 3 / 2021-05-25]: Support multiple file uploads, add channel_unreads and user_settings.");

        let messages = db.col::<Document>("messages");
        let mut cursor = messages
            .find(doc! {
                "attachment": {
                    "$exists": 1_i32
                }
            })
            .with_options(
                FindOptions::builder()
                    .projection(doc! {
                        "_id": 1_i32,
                        "attachments": [ "$attachment" ]
                    })
                    .build(),
            )
            .await
            .expect("Failed to fetch messages.");

        while let Some(result) = cursor.next().await {
            let doc = result.unwrap();
            let id = doc.get_str("_id").unwrap();
            let attachments = doc.get_array("attachments").unwrap();

            messages
                .update_one(
                    doc! { "_id": id },
                    doc! { "$unset": { "attachment": 1_i32 }, "$set": { "attachments": attachments } },
                )
                .await
                .unwrap();
        }

        db.db()
            .create_collection("channel_unreads")
            .await
            .expect("Failed to create channel_unreads collection.");

        db.db()
            .create_collection("user_settings")
            .await
            .expect("Failed to create user_settings collection.");
    }

    if revision <= 4 {
        info!("Running migration [revision 4 / 2021-06-01]: Add more server collections.");

        db.db()
            .create_collection("server_members")
            .await
            .expect("Failed to create server_members collection.");

        db.db()
            .create_collection("server_bans")
            .await
            .expect("Failed to create server_bans collection.");

        db.db()
            .create_collection("channel_invites")
            .await
            .expect("Failed to create channel_invites collection.");
    }

    if revision <= 5 {
        info!("Running migration [revision 5 / 2021-06-26]: Add permissions.");

        #[derive(Serialize)]
        struct Server {
            pub default_permissions: (i32, i32),
        }

        let server = Server {
            default_permissions: (0_i32, 0_i32),
        };

        db.col::<Document>("servers")
            .update_many(
                doc! {},
                doc! {
                    "$set": to_document(&server).unwrap()
                },
            )
            .await
            .expect("Failed to migrate servers.");
    }

    if revision <= 6 {
        info!("Running migration [revision 6 / 2021-07-09]: Add message text index.");

        db.db()
            .run_command(doc! {
                "createIndexes": "messages",
                "indexes": [
                    {
                        "key": {
                            "content": "text"
                        },
                        "name": "content"
                    }
                ]
            })
            .await
            .expect("Failed to create message index.");
    }

    if revision <= 7 {
        info!("Running migration [revision 7 / 2021-08-11]: Add message text index.");

        db.db()
            .create_collection("bots")
            .await
            .expect("Failed to create bots collection.");
    }

    if revision <= 8 {
        info!("Running migration [revision 8 / 2021-09-10]: Update to Authifier version 1.");

        db.db()
            .run_command(doc! {
                "dropIndexes": "accounts",
                "index": ["email", "email_normalised"]
            })
            .await
            .expect("Failed to delete legacy account indexes.");

        let col = db.col::<Document>("sessions");
        let mut cursor = db.col::<Document>("accounts").find(doc! {}).await.unwrap();

        while let Some(doc) = cursor.next().await {
            if let Ok(account) = doc {
                let id = account.get_str("_id").unwrap();
                if let Some(sessions) = account.get("sessions") {
                    #[derive(Deserialize)]
                    struct Session {
                        id: String,
                        token: String,
                        friendly_name: String,
                        subscription: Option<Document>,
                    }

                    let sessions = from_bson::<Vec<Session>>(sessions.clone()).unwrap();
                    for session in sessions {
                        info!("Converting session {} to new format.", &session.id);

                        let mut doc = doc! {
                            "_id": session.id,
                            "token": session.token,
                            "user_id": id,
                            "name": session.friendly_name,
                        };

                        if let Some(sub) = session.subscription {
                            doc.insert("subscription", sub);
                        }

                        col.insert_one(doc).await.ok();
                    }
                } else {
                    info!("Account doesn't have any sessions!");
                }
            }
        }

        db.col::<Document>("accounts")
            .update_many(
                doc! {},
                doc! {
                    "$unset": {
                        "sessions": 1_i32,
                    },
                    "$set": {
                        "mfa": {
                            "recovery_codes": []
                        }
                    }
                },
            )
            .await
            .unwrap();
    }

    if revision <= 9 {
        info!("Running migration [revision 9 / 2021-09-14]: Switch from last_message to last_message_id.");

        let mut cursor = db.col::<Document>("channels").find(doc! {}).await.unwrap();

        while let Some(doc) = cursor.next().await {
            if let Ok(channel) = doc {
                let channel_id = channel.get_str("_id").unwrap();
                if let Some(last_message) = channel.get("last_message") {
                    #[derive(Serialize, Deserialize, Debug, Clone)]
                    pub struct Obj {
                        #[serde(rename = "_id")]
                        id: String,
                    }

                    #[derive(Serialize, Deserialize, Debug, Clone)]
                    #[serde(untagged)]
                    pub enum LastMessage {
                        Obj(Obj),
                        Id(String),
                    }

                    let lm = from_bson::<LastMessage>(last_message.clone()).unwrap();
                    let id = match lm {
                        LastMessage::Obj(Obj { id }) => id,
                        LastMessage::Id(id) => id,
                    };

                    info!("Converting session {} to new format.", &channel_id);
                    db.col::<Document>("channels")
                        .update_one(
                            doc! {
                                "_id": channel_id
                            },
                            doc! {
                                "$set": {
                                    "last_message_id": id
                                },
                                "$unset": {
                                    "last_message": 1_i32,
                                }
                            },
                        )
                        .await
                        .unwrap();
                } else {
                    info!("{} has no last_message.", &channel_id);
                }
            }
        }
    }

    if revision <= 10 {
        info!("Running migration [revision 10 / 2021-11-01]: Remove nonce values on channels and servers.");

        db.col::<Document>("servers")
            .update_many(
                doc! {},
                doc! {
                    "$unset": {
                        "nonce": 1_i32,
                    }
                },
            )
            .await
            .unwrap();

        db.col::<Document>("channels")
            .update_many(
                doc! {},
                doc! {
                    "$unset": {
                        "nonce": 1_i32,
                    }
                },
            )
            .await
            .unwrap();
    }

    if revision <= 11 {
        info!("Running migration [revision 11 / 2021-11-14]: Add indexes to database.");

        db.db()
            .run_command(doc! {
                "createIndexes": "messages",
                "indexes": [
                    {
                        "key": {
                            "channel": 1_i32
                        },
                        "name": "channel"
                    }
                ]
            })
            .await
            .expect("Failed to create message index.");

        db.db()
            .run_command(doc! {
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

        db.db()
            .run_command(doc! {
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
    }

    if revision <= 12 {
        info!("Running migration [revision 12 / 2021-11-21]: Add indexes to database.");

        db.db()
            .run_command(doc! {
                "createIndexes": "messages",
                "indexes": [
                    {
                        "key": {
                            "channel": 1_i32,
                            "_id": 1_i32
                        },
                        "name": "channel_id_compound"
                    }
                ]
            })
            .await
            .expect("Failed to create message index.");
    }

    if revision <= 13 {
        info!("Running migration [revision 13 / 22-02-2022]: Wipe legacy permission values.");

        warn!("This is a destructive operation and will wipe existing permission data (excl. defaults for SendMessage).");
        warn!("Taking a backup is advised.");
        warn!("Continuing in 10 seconds...");
        tokio::time::sleep(Duration::from_secs(10)).await;

        let servers = db.col::<Document>("servers");
        let mut cursor = servers.find(doc! {}).await.unwrap();

        while let Some(Ok(mut document)) = cursor.next().await {
            let id = document.get_str("_id").unwrap().to_string();
            info!("Updating server {id}");

            let mut update = doc! {};

            // Try to pluck channel permission SendMessage (0x2)
            // Structure of default_permissions used to be [server, channel]
            let has_send = document
                .get_array("default_permissions")
                .map(|x| {
                    x.get(1)
                        .map(|x| x.as_i32().map(|x| (x as u32 & 0x2) == 0x2))
                })
                .ok()
                .flatten()
                .flatten()
                .unwrap_or_default();

            update.insert(
                "default_permissions",
                // Remove Send Message permission if it wasn't originally granted
                (4000323584).bitxor(if has_send { 0 } else { (1 << 22) as u64 }) as i64,
            );

            if let Some(Bson::Document(mut roles)) = document.remove("roles") {
                for role in roles.keys().cloned().collect::<Vec<String>>() {
                    if let Some(Bson::Document(role)) = roles.get_mut(role) {
                        role.insert(
                            "permissions",
                            doc! {
                                "a": 0_i64,
                                "d": 0_i64,
                            },
                        );
                    }
                }

                update.insert("roles", roles);
            }

            servers
                .update_one(doc! { "_id": id }, doc! { "$set": update })
                .await
                .unwrap();
        }

        let channels = db.col::<Document>("channels");
        let mut cursor = channels.find(doc! {}).await.unwrap();

        while let Some(Ok(document)) = cursor.next().await {
            let id = document.get_str("_id").unwrap().to_string();
            info!("Updating channel {id}");

            let mut unset = doc! {
                "permissions": 1_i32,
                "role_permissions": 1_i32,
            };

            // Try to pluck channel permission SendMessage (0x2)
            let has_send = document
                .get_i32("default_permissions")
                .map(|x| (x as u32 & 0x2) == 0x2)
                .unwrap_or(true);

            if has_send {
                // Let parent permissions fall through.
                unset.insert("default_permissions", 1_i32);
            }

            let mut update = doc! {
                "$unset": unset
            };

            if !has_send {
                // Block send message permission.
                update.insert(
                    "$set",
                    doc! {
                        "default_permissions": {
                            "a": 0_i64,
                            "d": (1 << 22) as i64
                        }
                    },
                );
            }

            channels
                .update_one(doc! { "_id": id }, update)
                .await
                .unwrap();
        }
    }

    if revision <= 14 {
        info!("Running migration [revision 14 / 21-04-2022]: Split content into content and system fields.");

        db.col::<Document>("messages")
            .update_many(
                doc! {
                    "content": {
                        "$type": "object"
                    }
                },
                doc! {
                    "$rename": {
                        "content": "system"
                    }
                },
            )
            .await
            .unwrap();
    }

    if revision <= 15 {
        info!("Running migration [revision 15 / 04-06-2022]: Migrate Authifier to latest version.");

        if !db
            .db()
            .collection::<Document>("mfa_tickets")
            .list_index_names()
            .await
            .unwrap_or_default()
            .contains(&"token".to_owned())
        {
            // Make sure all collections exist
            let list = db.db().list_collection_names().await.unwrap();
            let collections = ["accounts", "sessions", "invites", "mfa_tickets"];

            for name in collections {
                if !list.contains(&name.to_string()) {
                    db.db().create_collection(name).await.unwrap();
                }
            }

            // Setup index for `accounts`
            let col = db.db().collection::<Document>("accounts");
            col.drop_indexes().await.unwrap();

            db.db()
                .run_command(doc! {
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
                        }
                    ]
                })
                .await
                .unwrap();

            // Setup index for `sessions`
            let col = db.db().collection::<Document>("sessions");
            col.drop_indexes().await.unwrap();

            db.db()
                .run_command(doc! {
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

            // Setup index for `mfa_tickets`
            let col = db.db().collection::<Document>("mfa_tickets");
            col.drop_indexes().await.unwrap();

            db.db()
                .run_command(doc! {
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
        }
    }

    if revision <= 16 {
        info!("Running migration [revision 16 / 07-07-2022]: Add `emojis` collection and Authifier migration.");

        if !db
            .db()
            .collection::<Document>("accounts")
            .list_index_names()
            .await
            .expect("list of index names")
            .contains(&"account_deletion".to_owned())
        {
            db.db()
                .run_command(doc! {
                    "createIndexes": "accounts",
                    "indexes": [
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
        }

        db.db()
            .create_collection("emojis")
            .await
            .expect("Failed to create emojis collection.");

        db.db()
            .run_command(doc! {
                "createIndexes": "emojis",
                "indexes": [
                    {
                        "key": {
                            "parent.id": 1_i32,
                        },
                        "name": "parent_id"
                    }
                ]
            })
            .await
            .expect("Failed to create emoji parent index.");
    }

    if revision <= 17 {
        info!("Running migration [revision 17 / 15-07-2022]: Initialise `joined_at` property on server members.");

        db.col::<Document>("server_members")
            .update_many(
                doc! {},
                doc! {
                    "$set": {
                        "joined_at": DateTime::now().try_to_rfc3339_string().expect("Failed to convert the date to rfc3339")
                    }
                },
            )
            .await
            .expect("Failed to update server members.");
    }

    if revision <= 18 {
        info!("Running migration [revision 18 / 27-02-2022]: Create author index on messages. Drop plain channel index if exists.");

        if db
            .db()
            .run_command(doc! {
                "dropIndexes": "messages",
                "index": ["channel"]
            })
            .await
            .is_err()
        {
            info!("Failed to drop `messages.channel` index but this is ok since that means it's probably gone.");
        }

        db.db()
            .run_command(doc! {
                "createIndexes": "messages",
                "indexes": [
                    {
                        "key": {
                            "author": 1_i32,
                        },
                        "name": "author"
                    }
                ]
            })
            .await
            .expect("Failed to create messages author index.");
    }

    if revision <= 19 {
        info!(
            "Running migration [revision 19 / 27-02-2023]: Create report / snapshot collections."
        );

        db.db().create_collection("safety_reports").await.unwrap();

        db.db().create_collection("safety_snapshots").await.unwrap();
    }

    if revision <= 20 {
        info!("Running migration [revision 20 / 28-02-2023]: Add index `snapshot.report_id`.");

        db.db()
            .run_command(doc! {
                "createIndexes": "safety_snapshots",
                "indexes": [
                    {
                        "key": {
                            "report_id": 1_i32
                        },
                        "name": "report_id"
                    }
                ]
            })
            .await
            .expect("Failed to create safety snapshot index.");
    }

    if revision <= 21 {
        info!("Running migration [revision 21 / 31-05-2023]: Add collection `safety_strikes`.");

        db.db().create_collection("safety_strikes").await.unwrap();
    }

    if revision <= 22 {
        info!("Running migration [revision 22 / 31-05-2023]: Add moderator_id to account strikes.");

        db.col::<Document>("safety_strikes")
            .update_many(
                doc! {},
                doc! {
                    "$set": {
                        "moderator_id": "01EX2NCWQ0CHS3QJF0FEQS1GR4"
                    }
                },
            )
            .await
            .expect("Failed to update server members.");
    }

    if revision <= 23 {
        info!("Running migration [revision 23 / 10-06-2023]: Generate discriminators for users.");

        db.db()
            .run_command(doc! {
                "dropIndexes": "users",
                "index": "username"
            })
            .await
            .expect("Failed to drop existing username index.");

        #[derive(Serialize, Deserialize)]
        struct UserInformation {
            #[serde(rename = "_id")]
            id: String,
            username: String,
        }

        let re_username = regex::Regex::new(r"^(\p{L}|[\d_.-])+$").unwrap();

        let users: Vec<UserInformation> = db
            .col::<UserInformation>("users")
            .find(doc! {})
            .await
            .unwrap()
            .map(|doc| doc.expect("id and username"))
            .collect()
            .await;

        let search_space: Vec<String> = DISCRIMINATOR_SEARCH_SPACE.iter().cloned().collect();
        let mut claimed: HashSet<String> = HashSet::new();

        for i in 0..users.len() {
            let info = &users[i];
            let mut discriminator = {
                let mut rng = rand::thread_rng();
                search_space.choose(&mut rng).unwrap()
            };

            if re_username.is_match(&info.username) {
                while claimed.contains(&format!("{}#{}", info.username, discriminator)) {
                    let new_discriminator = {
                        let mut rng = rand::thread_rng();
                        search_space.choose(&mut rng).unwrap()
                    };

                    info!(
                        "Re-rolled {} to {new_discriminator} from {discriminator}",
                        info.username
                    );

                    discriminator = new_discriminator;
                }

                claimed.insert(format!("{}#{}", info.username, discriminator));

                info!(
                    "({}/{}) Migrating user \"{}\" to #{} - compliant",
                    i + 1,
                    users.len(),
                    info.username,
                    discriminator
                );

                db.col::<UserInformation>("users")
                    .update_one(
                        doc! {
                            "_id": &info.id
                        },
                        doc! {
                            "$set": {
                                "discriminator": discriminator
                            }
                        },
                    )
                    .await
                    .unwrap();
            } else {
                let mut sanitised = info
                    .username
                    .graphemes(true)
                    .filter(|s| re_username.is_match(s))
                    .collect::<String>();

                while sanitised.len() < 2 {
                    sanitised += "_";
                }

                while claimed.contains(&format!("{}#{}", sanitised, discriminator)) {
                    let new_discriminator = {
                        let mut rng = rand::thread_rng();
                        search_space.choose(&mut rng).unwrap()
                    };

                    info!("Re-rolled {sanitised} to {new_discriminator} from {discriminator}");
                    discriminator = new_discriminator;
                }

                claimed.insert(format!("{}#{}", sanitised, discriminator));

                info!(
                    "({}/{}) Migrating user \"{}\" to #{} - sanitised: \"{}\"",
                    i + 1,
                    users.len(),
                    info.username,
                    discriminator,
                    sanitised
                );

                db.col::<UserInformation>("users")
                    .update_one(
                        doc! {
                            "_id": &info.id
                        },
                        doc! {
                            "$set": {
                                "username": sanitised,
                                "discriminator": discriminator,
                                "display_name": &info.username
                            }
                        },
                    )
                    .await
                    .unwrap();
            }
        }
    }

    if revision <= 24 {
        info!("Running migration [revision 24 / 09-06-2023]: Add collection `channel_webhooks` if not exists, update users index.");

        db.db().create_collection("channel_webhooks").await.ok();

        db.db()
            .run_command(doc! {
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
    };

    if revision <= 25 {
        info!("Running migration [revision 25 / 11-06-2023]: Add permissions to webhooks.");

        db.col::<Document>("webhooks")
            .update_many(
                doc! {},
                doc! {
                    "$set": {
                        "permissions": *DEFAULT_WEBHOOK_PERMISSIONS as i64
                    }
                },
            )
            .await
            .expect("Failed to update webhooks.");
    }

    if revision <= 25 {
        info!("Running migration [revision 25 / 15-06-2023]: Add collection `ratelimit_events` with index.");

        db.db().create_collection("ratelimit_events").await.ok();

        db.db()
            .run_command(doc! {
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
    }

    if revision <= 26 {
        // Need to migrate fields on attachments, change `user_id`, `object_id`, etc to `parent`.
        info!("Running migration [revision 26 / 15-05-2024]: fix invites being incorrectly serialized with wrong enum tagging.");

        auto_derived!(
            pub enum OldInvite {
                Server {
                    #[serde(rename = "_id")]
                    code: String,
                    server: String,
                    creator: String,
                    channel: String,
                },
                Group {
                    #[serde(rename = "_id")]
                    code: String,
                    creator: String,
                    channel: String,
                },
            }
        );

        #[derive(serde::Serialize, serde::Deserialize)]
        struct Outer {
            _id: ObjectId,
            #[serde(flatten)]
            invite: OldInvite,
        }

        let invites = db
            .db()
            .collection::<Outer>("channel_invites")
            .find(doc! {
                "type": { "$exists": false }
            })
            .await
            .expect("failed to find invites")
            .filter_map(|s| async { s.ok() })
            .collect::<Vec<Outer>>()
            .await
            .into_iter()
            .map(|invite| match invite.invite {
                OldInvite::Server {
                    code,
                    server,
                    creator,
                    channel,
                } => Invite::Server {
                    code,
                    server,
                    creator,
                    channel,
                },
                OldInvite::Group {
                    code,
                    creator,
                    channel,
                } => Invite::Group {
                    code,
                    creator,
                    channel,
                },
            })
            .collect::<Vec<Invite>>();

        if !invites.is_empty() {
            db.db()
                .collection("channel_invites")
                .insert_many(invites)
                .await
                .expect("failed to insert corrected invite");

            db.db()
                .collection::<Outer>("channel_invites")
                .delete_many(doc! {
                    "type": { "$exists": false }
                })
                .await
                .expect("failed to find invites");
        }
    }

    if revision <= 27 {
        info!("Running migration [revision 27 / 21-07-2024]: create message pinned index.");

        db.db()
            .run_command(doc! {
                "createIndexes": "messages",
                "indexes": [
                    {
                        "key": {
                            "channel": 1_i32,
                            "pinned": 1_i32
                        },
                        "name": "channel_pinned_compound"
                    }
                ]
            })
            .await
            .expect("Failed to create message index.");
    }

    if revision <= 28 {
        info!("Running migration [revision 28 / 10-09-2024]: Add support for new Autumn.");

        db.db().create_collection("attachment_hashes").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "attachments",
                "indexes": [
                    {
                        "key": {
                            "hash": 1_i32
                        },
                        "name": "hash"
                    }
                ]
            })
            .await
            .expect("Failed to create attachments index.");

        db.db()
            .run_command(doc! {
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
    }

    // Revision 29 omitted due to bug.

    if revision <= 30 {
        info!("Running migration [revision 30 / 29-09-2024]: Add index for used_for.id to attachments.");

        db.db()
            .run_command(doc! {
                "createIndexes": "attachments",
                "indexes": [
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
    }

    if revision <= 31 {
        info!("Running migration [revision 31 / 31-10-2024]: Add creator_id to webhooks and delete those whose channels don't exist.");

        #[derive(serde::Serialize, serde::Deserialize)]
        struct WebhookShell {
            _id: String,
            channel_id: String,
        }

        #[allow(clippy::enum_variant_names)]
        #[derive(serde::Serialize, serde::Deserialize)]
        enum Channel {
            Group { owner: String },
            TextChannel { server: String },
            VoiceChannel { server: String },
        }

        let webhooks = db
            .db()
            .collection::<WebhookShell>("channel_webhooks")
            .find(doc! {})
            .await
            .expect("webhooks")
            .filter_map(|s| async { s.ok() })
            .collect::<Vec<WebhookShell>>()
            .await;

        for webhook in webhooks {
            match db
                .col::<Channel>("channels")
                .find_one(doc! { "_id": &webhook.channel_id })
                .await
                .unwrap()
            {
                Some(channel) => {
                    let creator_id = match channel {
                        Channel::Group { owner, .. } => owner,
                        Channel::TextChannel { server, .. }
                        | Channel::VoiceChannel { server, .. } => {
                            let server = db.fetch_server(&server).await.expect("server");
                            server.owner
                        }
                    };

                    db.db()
                        .collection::<Document>("channel_webhooks")
                        .update_one(
                            doc! {
                                "_id": webhook._id,
                            },
                            doc! {
                                "$set" : {
                                    "creator_id": creator_id
                                }
                            },
                        )
                        .await
                        .expect("update webhook");
                }
                None => {
                    db.db()
                        .collection::<WebhookShell>("channel_webhooks")
                        .delete_one(doc! { "_id": webhook._id })
                        .await
                        .expect("failed to delete invalid webhook");
                }
            }
        }
    }

    if revision <= 32 {
        info!(
            "Running migration [revision 32 / 12-05-2025]: (Authifier) Add last_seen to sessions."
        );

        loop {
            #[derive(Deserialize)]
            struct SessionId {
                _id: String,
            }

            let sessions: Vec<SessionId> = db
                .db()
                .collection("sessions")
                .find(doc! {
                    "$or": [
                        { "last_seen": { "$exists": false } },
                        { "last_seen": "1970-01-01T00:00:00.000Z" }
                    ]
                })
                .limit(50_000) // about 400 batches for 2 million
                .await
                .expect("Failed to create cursor for sessions!")
                .map(|doc| doc.expect("id and username"))
                .collect()
                .await;

            if sessions.is_empty() {
                break;
            }

            for session in sessions {
                let timestamp = iso8601_timestamp::Timestamp::from(Ulid::from_string(&session._id).unwrap().datetime());

                db.db()
                    .collection::<Document>("sessions")
                    .update_one(
                        doc! {
                            "_id": &session._id.to_string(),
                        },
                        doc! {
                            "$set": {
                                "last_seen": timestamp.format().to_string()
                            }
                        },
                    )
                    .await
                    .expect("Failed to update a session.");
            }
        }
    }

    if revision <= 40 {
        info!(
            "Running migration [revision |> 40 / 30-05-2025]: Set last policy acknowlegement date to now and create policy changes collection."
        );

        db.db()
            .create_collection("policy_changes")
            .await
            .expect("Failed to create policy_changes collection.");

        db.db()
            .collection::<User>("users")
            .update_many(
                doc! {},
                doc! {
                    "$set": {
                        "last_acknowledged_policy_change": to_bson(&Timestamp::now_utc())
                            .expect("failed to serialise timestamp")
                    }
                },
            )
            .await
            .expect("failed to update users");
    }

    if revision <= 43 {
        info!(
            "Running migration [revision 43 / 05-06-2025]: convert role ranks to uniform numbers."
        );

        #[derive(Serialize, Deserialize, Clone)]
        struct Role {
            pub rank: i64,
        }

        #[derive(Serialize, Deserialize, Clone)]
        struct Server {
            #[serde(rename = "_id")]
            pub id: String,
            #[serde(default = "HashMap::<String, Role>::new")]
            pub roles: HashMap<String, Role>,
        }

        let mut servers = db
            .db()
            .collection::<Server>("servers")
            .find(doc! {
                "roles": {
                    "$exists": true,
                    "$ne": []
                }
            })
            .await
            .unwrap()
            .filter_map(|s| async { s.ok() })
            .boxed();

        while let Some(server) = servers.next().await {
            let mut ordered_roles = server.roles.clone().into_iter().collect::<Vec<_>>();
            ordered_roles.sort_by(|(_, role_a), (_, role_b)| role_a.rank.cmp(&role_b.rank));
            let ordered_roles = ordered_roles
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>();

            let mut doc = doc! {};

            for id in server.roles.keys() {
                doc.insert(
                    format!("roles.{id}.rank"),
                    ordered_roles.iter().position(|x| id == x).unwrap() as i64,
                );
            }

            db.db()
                .collection::<Server>("servers")
                .update_one(doc! { "_id": &server.id }, doc! { "$set": doc })
                .await
                .unwrap();
        }
    }

    if revision <= 46 {
        info!("Running migration [revision 46 / 29-04-2025]: Convert all `VoiceChannel`'s into `TextChannel`");

        db.col::<Document>("channels")
            .update_many(
                doc! { "channel_type": "VoiceChannel" },
                doc! {
                    "$set": {
                        "channel_type": "TextChannel",
                        "voice": {}
                    }
                },
            )
            .await
            .expect("Failed to update voice channels");
    };

    if revision <= 48 {
        info!("Running migration [revision 48 / 22-10-2025]: Add Video + Listen to default permissions");

        db.col::<Document>("servers")
            .update_many(
                doc! { },
                doc! {
                    "$bit": {
                        "default_permissions": {
                            "or": (ChannelPermission::Video + ChannelPermission::Speak + ChannelPermission::Listen) as i64
                        },
                    }
                }
            )
            .await
            .expect("Failed to update default_permissions");
    };

    if revision <= 49 {
        info!("Running migration [revision 49 / 12-12-2025]: Add _id key to roles");

        #[derive(Serialize, Deserialize, Clone)]
        struct Server {
            #[serde(rename = "_id")]
            pub id: String,
            #[serde(default = "HashMap::<String, Document>::new")]
            pub roles: HashMap<String, Document>,
        }

        let mut servers = db
            .db()
            .collection::<Server>("servers")
            .find(doc! {
                "roles": {
                    "$exists": true,
                    "$ne": {}
                }
            })
            .await
            .unwrap()
            .map(|res| res.expect("Failed to decode Server { id, roles }"));

        while let Some(server) = servers.next().await {
            let mut doc = doc! {};

            for id in server.roles.keys() {
                doc.insert(format!("roles.{id}._id"), id);
            }

            db.db()
                .collection::<Server>("servers")
                .update_one(doc! { "_id": &server.id }, doc! { "$set": doc })
                .await
                .unwrap();
        }
    };

    if revision <= 50 {
        info!("Running migration [revision 50 / 13-04-2026]: Rename invites collection to account_invites");

        db.db()
            .client()
            .database("admin")
            .run_command(doc! {
                "renameCollection": "revolt.invites",
                "to": "revolt.account_invites",
                "dropTarget": true
            })
            .await
            .unwrap();
    }

    if revision <= 51 {
        info!("Running migration [revision 51 / 07-07-2026]: Create E2EE collections and indexes");

        db.db().create_collection("e2ee_identity").await.ok();
        db.db().create_collection("e2ee_prekeys").await.ok();
        db.db().create_collection("e2ee_queue").await.ok();

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create e2ee_identity index.");

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create e2ee_prekeys index.");

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create e2ee_queue index.");
    }

    if revision <= 52 {
        info!("Running migration [revision 52 / 07-07-2026]: Create E2EE blob collection");

        db.db().create_collection("e2ee_blobs").await.ok();
        // Lookups are by _id (built-in index); the TTL sweep is an _id range
        // scan with an in-range size filter — no additional index needed
    }

    if revision <= 53 {
        info!("Running migration [revision 53 / 08-07-2026]: Create E2EE key-backup collection");

        db.db().create_collection("e2ee_backups").await.ok();

        // One backup blob per (user_id, device_id). The composite _id already
        // guarantees uniqueness; this named index makes the per-user restore
        // fetch and the account-deletion cascade efficient.
        db.db()
            .run_command(doc! {
                "createIndexes": "e2ee_backups",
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
            .expect("Failed to create e2ee_backups index.");
    }

    if revision <= 54 {
        info!("Running migration [revision 54 / 09-07-2026]: Create calendar events collections and indexes");

        // Existing deployments predate the calendar feature: init.rs only covers fresh
        // DBs. Collections + indexes mirror init.rs exactly; both operations are
        // idempotent (create_collection errors are ignored; createIndexes is a no-op
        // when key+name already match), so a re-run or a fresh DB is safe.
        db.db().create_collection("calendar_events").await.ok();
        db.db().create_collection("event_rsvps").await.ok();
        db.db().create_collection("event_reminders_sent").await.ok();

        db.db()
            .run_command(doc! {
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
                    // Global (server-agnostic) bound for crond's cross-server reminder
                    // scan, which filters on series_end/start without a server prefix
                    // (design §9).
                    {
                        "key": {
                            "series_end": 1_i32,
                        },
                        "name": "series_end_global"
                    }
                ]
            })
            .await
            .expect("Failed to create calendar_events indexes.");

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create event_rsvps indexes.");

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create event_reminders_sent indexes.");
    }

    if revision <= 55 {
        info!("Running migration [revision 55 / 10-07-2026]: Create MLS delivery-service collections and indexes (media E2EE)");

        // Existing deployments predate media E2EE: init.rs only covers fresh
        // DBs. Collections + indexes mirror init.rs exactly; both operations
        // are idempotent (create_collection errors are ignored; createIndexes
        // is a no-op when key+name already match), so a re-run or a fresh DB
        // is safe.
        db.db().create_collection("mls_key_packages").await.ok();
        db.db().create_collection("mls_groups").await.ok();
        db.db().create_collection("mls_commits").await.ok();
        db.db().create_collection("mls_join_intents").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "mls_key_packages",
                "indexes": [
                    {
                        "key": {
                            "user_id": 1_i32,
                            "device_id": 1_i32,
                            "last_resort": 1_i32
                        },
                        "name": "user_device_last_resort"
                    },
                    {
                        "key": {
                            "expires_at": 1_i32
                        },
                        "name": "expires_at"
                    }
                ]
            })
            .await
            .expect("Failed to create mls_key_packages indexes.");

        // The channel-scoped create-race arbitration (media-E2EE plan
        // §1.2/A5): at most ONE open group per channel.
        db.db()
            .run_command(doc! {
                "createIndexes": "mls_groups",
                "indexes": [
                    {
                        "key": {
                            "channel_id": 1_i32
                        },
                        "name": "open_channel_group",
                        "unique": true,
                        "partialFilterExpression": { "open": true }
                    }
                ]
            })
            .await
            .expect("Failed to create mls_groups indexes.");

        db.db()
            .run_command(doc! {
                "createIndexes": "mls_commits",
                "indexes": [
                    {
                        "key": {
                            "group_id": 1_i32,
                            "epoch": 1_i32
                        },
                        "name": "group_epoch"
                    }
                ]
            })
            .await
            .expect("Failed to create mls_commits indexes.");

        db.db()
            .run_command(doc! {
                "createIndexes": "mls_join_intents",
                "indexes": [
                    {
                        "key": {
                            "group_id": 1_i32
                        },
                        "name": "group_id"
                    }
                ]
            })
            .await
            .expect("Failed to create mls_join_intents indexes.");
    }

    if revision <= 56 {
        info!("Running migration [revision 56 / 11-07-2026]: Create thread_members collection and thread indexes");

        // Existing deployments predate threads: init.rs only covers fresh DBs.
        // Collections + indexes mirror init.rs exactly; both operations are
        // idempotent (create_collection errors are ignored; createIndexes is a
        // no-op when key+name already match), so a re-run or a fresh DB is safe.
        db.db().create_collection("thread_members").await.ok();

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create thread_members indexes.");

        // Serves the per-channel threads list, the active-thread cap and the
        // crond auto-archive scan.
        db.db()
            .run_command(doc! {
                "createIndexes": "channels",
                "indexes": [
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
    }

    if revision <= 57 {
        info!("Running migration [revision 57 / 12-07-2026]: Create application_commands and interactions collections (slash-command bots)");

        // Existing deployments predate slash commands: init.rs only covers
        // fresh DBs. Collections + indexes mirror init.rs exactly; both
        // operations are idempotent (create_collection errors are ignored;
        // createIndexes is a no-op when key+name already match), so a re-run
        // or a fresh DB is safe.
        db.db().create_collection("application_commands").await.ok();
        db.db().create_collection("interactions").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "application_commands",
                "indexes": [
                    // Uniqueness backstop for the (bot, scope, name) triple —
                    // global commands store `server` as missing/null, which
                    // the index treats as a value, so global names are unique
                    // per bot too.
                    {
                        "key": {
                            "bot_id": 1_i32,
                            "server": 1_i32,
                            "name": 1_i32
                        },
                        "name": "bot_scope_name",
                        "unique": true
                    },
                    // Serves the per-channel command picker (server-scoped
                    // OR global commands).
                    {
                        "key": {
                            "server": 1_i32
                        },
                        "name": "server"
                    }
                ]
            })
            .await
            .expect("Failed to create application_commands indexes.");

        // `interactions` needs a bot_id index for the bot-deletion cascade;
        // expiry cleanup deletes by _id range (ULID clock) so the primary
        // index covers it.
        db.db()
            .run_command(doc! {
                "createIndexes": "interactions",
                "indexes": [
                    {
                        "key": {
                            "bot_id": 1_i32
                        },
                        "name": "bot_id"
                    }
                ]
            })
            .await
            .expect("Failed to create interactions indexes.");
    }

    if revision <= 58 {
        info!("Running migration [revision 58 / 13-07-2026]: Create polls and poll_votes collections (Discord-style polls)");

        // Existing deployments predate polls: init.rs only covers fresh DBs.
        // Collections + indexes mirror init.rs exactly; both operations are
        // idempotent (create_collection errors are ignored; createIndexes is
        // a no-op when key+name already match), so a re-run or a fresh DB is
        // safe.
        db.db().create_collection("polls").await.ok();
        db.db().create_collection("poll_votes").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "polls",
                "indexes": [
                    // One poll per message; serves the message-deletion
                    // cascade.
                    {
                        "key": {
                            "message": 1_i32
                        },
                        "name": "message",
                        "unique": true
                    },
                    // Serves the crond expiry scan (open polls past their
                    // expiry).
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
            .expect("Failed to create polls indexes.");

        db.db()
            .run_command(doc! {
                "createIndexes": "poll_votes",
                "indexes": [
                    // Multikey (answer_ids is an array): serves the
                    // author-gated voters-per-answer listing and the
                    // recount-at-close fetch.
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
            .expect("Failed to create poll_votes indexes.");
    }

    if revision <= 59 {
        info!("Running migration [revision 59 / 13-07-2026]: Create scheduled_messages collection (message scheduling)");

        // Existing deployments predate scheduled messages: init.rs only
        // covers fresh DBs. Collection + indexes mirror init.rs exactly;
        // both operations are idempotent (create_collection errors are
        // ignored; createIndexes is a no-op when key+name already match),
        // so a re-run or a fresh DB is safe.
        db.db().create_collection("scheduled_messages").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "scheduled_messages",
                "indexes": [
                    // Serves the crond due-delivery scan (pending rows past
                    // their instant) and the retention sweep.
                    {
                        "key": {
                            "status": 1_i32,
                            "scheduled_at": 1_i32
                        },
                        "name": "status_scheduled_at"
                    },
                    // Serves the author-scoped pending list and the pending
                    // caps.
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
            .expect("Failed to create scheduled_messages indexes.");
    }

    if revision <= 60 {
        info!("Running migration [revision 60 / 14-07-2026]: Create channel_follows collection (announcement channels)");

        // Existing deployments predate announcement channels: init.rs only
        // covers fresh DBs. Collection + indexes mirror init.rs exactly;
        // both operations are idempotent (create_collection errors are
        // ignored; createIndexes is a no-op when key+name already match),
        // so a re-run or a fresh DB is safe.
        db.db().create_collection("channel_follows").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "channel_follows",
                "indexes": [
                    // Unique (source, target) makes follows idempotent AND
                    // serves the follower-list + publish fan-out (source
                    // prefix).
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
            .expect("Failed to create channel_follows indexes.");
    }

    if revision <= 61 {
        info!("Running migration [revision 61 / 14-07-2026]: Create sounds collection (soundboard)");

        // Existing deployments predate the soundboard: init.rs only covers
        // fresh DBs. Collection + index mirror init.rs exactly; both
        // operations are idempotent (create_collection errors are ignored;
        // createIndexes is a no-op when key+name already match), so a re-run
        // or a fresh DB is safe.
        db.db().create_collection("sounds").await.ok();

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create sounds indexes.");
    }

    if revision <= 62 {
        info!("Running migration [revision 62 / 19-07-2026]: Server discovery indexes");

        // Public directory + admin approval queue. Both flags are sparse
        // (false = absent field, skip_serializing_if = if_false), so the
        // queries use {"$ne": true} — these exact-match indexes serve the
        // `true` side, which is the only side ever queried by equality.
        db.db()
            .run_command(doc! {
                "createIndexes": "servers",
                "indexes": [
                    // Serves the public /discover/servers listing.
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
    }

    if revision <= 63 {
        info!("Running migration [revision 63 / 19-07-2026]: Create user_stream_connections collection (streaming connections)");

        // Private collection holding linked Twitch/YouTube channels +
        // provider tokens (never exposed on User). Same idempotency
        // contract as prior collection migrations; mirrors init.rs.
        db.db()
            .create_collection("user_stream_connections")
            .await
            .ok();

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create user_stream_connections indexes.");
    }

    if revision <= 64 {
        info!("Running migration [revision 64 / 19-07-2026]: Create server_boosts collection (server boosts)");

        // One document per boost slot (user-owned, optionally allocated to
        // a server). Same idempotency contract as prior collection
        // migrations; mirrors init.rs.
        db.db().create_collection("server_boosts").await.ok();

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create server_boosts indexes.");
    }

    if revision <= 65 {
        info!("Running migration [revision 65 / 25-07-2026]: Create discord_import_jobs collection (Discord server import)");

        // One document per import attempt, driven by the crond claim
        // worker. Same idempotency contract as prior collection
        // migrations; mirrors init.rs.
        db.db().create_collection("discord_import_jobs").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "discord_import_jobs",
                "indexes": [
                    // ENFORCES one active import per user. delta's
                    // read-then-insert check is a TOCTOU — N concurrent
                    // requests all read "no active job" and would each
                    // create a server + invite. Partial, so the unique
                    // constraint applies only to non-terminal rows and a
                    // user's finished imports never block a new one.
                    // `insert_discord_import_job` maps the resulting 11000
                    // to ImportAlreadyInProgress.
                    // NB: $in inside partialFilterExpression needs MongoDB
                    // 6.0+.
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
                    // Serves the one-active-import-per-user lookup for
                    // terminal rows too (job history by user).
                    {
                        "key": {
                            "user_id": 1_i32
                        },
                        "name": "user_id"
                    },
                    // Serves the claim worker's Queued pick and the
                    // sweeper's non-terminal + stale-heartbeat scan.
                    {
                        "key": {
                            "status": 1_i32
                        },
                        "name": "status"
                    }
                ]
            })
            .await
            .expect("Failed to create discord_import_jobs indexes.");
    }

    if revision <= 66 {
        info!("Running migration [revision 66 / 26-07-2026]: Create softres_sheets / softres_reserves collections (soft-reserve loot sheets)");

        // Same idempotency contract as prior collection migrations;
        // mirrors init.rs. The unique specs here MUST stay identical to
        // the copies in init.rs and the softres ops tests.
        db.db().create_collection("softres_sheets").await.ok();
        db.db().create_collection("softres_reserves").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "softres_sheets",
                "indexes": [
                    // One sheet per message; serves the message-deletion
                    // cascade.
                    {
                        "key": {
                            "message": 1_i32
                        },
                        "name": "message",
                        "unique": true
                    },
                    // ENFORCES one sheet per calendar event — delta's
                    // create-time check is a TOCTOU and the loser of the
                    // concurrent double-link race must fail here (mapped
                    // to SoftResEventAlreadyLinked). Sparse: un-linked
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
                    // Serves the server-deletion cascade. Sparse: DM/group
                    // sheets have NO server field.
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
            .expect("Failed to create softres_sheets indexes.");

        db.db()
            .run_command(doc! {
                "createIndexes": "softres_reserves",
                "indexes": [
                    // Serves the full-sheet fetch (render/export).
                    {
                        "key": {
                            "sheet": 1_i32
                        },
                        "name": "sheet"
                    },
                    // Multikey (items is an array): serves the per-item
                    // cap count.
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
            .expect("Failed to create softres_reserves indexes.");
    }

    if revision <= 67 {
        info!("Running migration [revision 67 / 27-07-2026]: Create remote_control_audit collection (remote-control grant lifecycle audit)");

        // Same idempotency contract as prior collection migrations;
        // mirrors init.rs — keep the index specs identical there.
        db.db().create_collection("remote_control_audit").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "remote_control_audit",
                "indexes": [
                    // Serves per-channel audit review.
                    {
                        "key": {
                            "channel_id": 1_i32,
                            "created_at": 1_i32
                        },
                        "name": "channel_created"
                    },
                    // Serves the abuse lookup — rows pivoted on the account
                    // that was (or would have been) given control.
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
            .expect("Failed to create remote_control_audit indexes.");
    }

    if revision <= 68 {
        info!("Running migration [revision 68 / 19-08-2026]: Add UseWatchTogether to servers' default permissions");

        // `DEFAULT_PERMISSION` is stored onto `Server.default_permissions` at
        // creation and read back from there, so the constant alone reaches
        // only NEW servers (revision-48 shape). Same $bit or, same
        // idempotency: re-running it is a no-op.
        db.col::<Document>("servers")
            .update_many(
                doc! {},
                doc! {
                    "$bit": {
                        "default_permissions": {
                            "or": ChannelPermission::UseWatchTogether as i64
                        },
                    }
                },
            )
            .await
            .expect("Failed to add UseWatchTogether to default_permissions");
    }

    if revision <= 69 {
        info!("Running migration [revision 69 / 25-08-2026]: Create user_respect collection (profile respect wall)");

        // Same idempotency contract as prior collection migrations;
        // mirrors init.rs. The unique spec here MUST stay identical to
        // the copies in init.rs and the user_respect ops tests.
        db.db().create_collection("user_respect").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "user_respect",
                "indexes": [
                    // ENFORCES one entry per (target, author) pair — delta's
                    // upsert probe is a TOCTOU and the loser of a concurrent
                    // first-write race must fail here (mapped to NoEffect).
                    // Also serves the wall fetch via the target prefix.
                    {
                        "key": {
                            "target_id": 1_i32,
                            "author_id": 1_i32
                        },
                        "name": "target_author",
                        "unique": true
                    },
                    // Serves the account-deletion cascade's author side and
                    // the block cascade.
                    {
                        "key": {
                            "author_id": 1_i32
                        },
                        "name": "author"
                    }
                ]
            })
            .await
            .expect("Failed to create user_respect indexes.");
    }

    if revision <= 70 {
        info!("Running migration [revision 70 / 25-09-2026]: Add UseSoundboard to pre-soundboard servers' default permissions");

        // UseSoundboard joined DEFAULT_PERMISSION with the soundboard itself
        // (2026-07-14), but DEFAULT_PERMISSION is copied onto a server at
        // creation, so servers made before that never got it and every
        // member there hit 403 on the soundboard. Revision 61 only created
        // the `sounds` collection.
        //
        // Unlike revision 68, this runs months after the bit existed, so a
        // server created since then that lacks it had it taken away on
        // purpose. Only servers created before 2026-07-15T00:00Z are touched:
        // ULID ids sort by creation time, and 01KXHH5F00 is that instant's
        // 10-character time prefix. `$bit or` only adds the bit and is a
        // no-op on re-run.
        db.col::<Document>("servers")
            .update_many(
                doc! { "_id": { "$lt": "01KXHH5F00" } },
                doc! {
                    "$bit": {
                        "default_permissions": {
                            "or": ChannelPermission::UseSoundboard as i64
                        },
                    }
                },
            )
            .await
            .expect("Failed to add UseSoundboard to default_permissions");
    }

    if revision <= 71 {
        info!("Running migration [revision 71 / 25-09-2026]: Create referrals / referral_codes / donations / donation_claim_codes collections, add supporter indexes to users (referrals + donation perks)");

        // Same idempotency contract as prior collection migrations;
        // mirrors init.rs. The unique specs here MUST stay identical to
        // the copies in init.rs.
        db.db().create_collection("referrals").await.ok();
        db.db().create_collection("referral_codes").await.ok();
        db.db().create_collection("donations").await.ok();
        db.db().create_collection("donation_claim_codes").await.ok();

        db.db()
            .run_command(doc! {
                "createIndexes": "referrals",
                "indexes": [
                    // Serves the per-referrer counts by status (profile
                    // tally and the weekly cap) via the referrer prefix.
                    {
                        "key": {
                            "referrer": 1_i32,
                            "status": 1_i32
                        },
                        "name": "referrer_status"
                    },
                    // Serves the crond sweep over Pending rows.
                    {
                        "key": {
                            "status": 1_i32
                        },
                        "name": "status"
                    }
                ]
            })
            .await
            .expect("Failed to create referrals indexes.");

        db.db()
            .run_command(doc! {
                "createIndexes": "referral_codes",
                "indexes": [
                    // ENFORCES one code per user — the lazy create is a
                    // TOCTOU and the loser of a concurrent first-fetch race
                    // must fail here. Also serves the by-user lookup and
                    // the account-deletion cascade.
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
            .expect("Failed to create referral_codes indexes.");

        db.db()
            .run_command(doc! {
                "createIndexes": "donations",
                "indexes": [
                    // ENFORCES webhook idempotency — Ko-fi retries deliver
                    // the same message_id, and a concurrent redelivery must
                    // fail here rather than record the donation twice.
                    {
                        "key": {
                            "message_id": 1_i32
                        },
                        "name": "message_id",
                        "unique": true
                    },
                    // Serves the supporter-total recompute and the
                    // account-deletion unlink.
                    {
                        "key": {
                            "user": 1_i32
                        },
                        "name": "user"
                    },
                    // Serves the claim-by-email match and the stale-HMAC
                    // wipe. Sparse: rows with no email, or already
                    // wiped, have NO payer_hmac field.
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
            .expect("Failed to create donations indexes.");

        db.db()
            .run_command(doc! {
                "createIndexes": "donation_claim_codes",
                "indexes": [
                    // Serves the by-user lookup and the account-deletion
                    // cascade.
                    {
                        "key": {
                            "user": 1_i32
                        },
                        "name": "user"
                    }
                ]
            })
            .await
            .expect("Failed to create donation_claim_codes indexes.");

        // All sparse: each field is absent on almost every user, so the
        // indexes hold only the few users that carry it.
        db.db()
            .run_command(doc! {
                "createIndexes": "users",
                "indexes": [
                    // Multikey: serves attaching a renewal to its user by
                    // payer HMAC.
                    {
                        "key": {
                            "supporter.payer_hmacs": 1_i32
                        },
                        "name": "supporter.payer_hmacs",
                        "sparse": true
                    },
                    // Serves the crond scan for users still owed a
                    // referral verdict.
                    {
                        "key": {
                            "referral_pending": 1_i32
                        },
                        "name": "referral_pending",
                        "sparse": true
                    },
                    // Serves the welcome-trial expiry window scan.
                    {
                        "key": {
                            "welcomed_at": 1_i32
                        },
                        "name": "welcomed_at",
                        "sparse": true
                    },
                    // Serves the monthly-supporter lapse window scan.
                    {
                        "key": {
                            "supporter.monthly_until": 1_i32
                        },
                        "name": "supporter.monthly_until",
                        "sparse": true
                    },
                    // Serves the referral-milestone threshold scan.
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
            .expect("Failed to create users supporter indexes.");
    }

    if revision <= 72 {
        info!("Running migration [revision 72 / 27-09-2026]: Designate a server's lone voice channel named afk as its AFK channel");

        // Before the AFK channel was a server setting, the client treated any
        // channel whose lower-cased name is "afk" as one (join muted). This
        // points `Server.afk_channel_id` at that channel wherever the choice
        // is unambiguous; `afk_backfill_designation` holds the rule.
        //
        // Designation only: nothing is deleted and no idle timeout is set,
        // so no backfilled server starts auto-moving anyone. It is still a
        // behavior change - the old client only joined such a channel
        // muted, while a designation is a hard publish gate at the SFU that
        // binds the owner too.
        //
        // No voice re-sync (this bypasses `sync_afk_designation_change`):
        // members already sitting in a backfilled channel at deploy keep the
        // grant they were minted until they rejoin.
        //
        // One pass over voice-carrying channels grouped by server (the
        // revision 13 channel cursor), then one pass over undesignated
        // servers (the revision 49 server cursor). `channels.server` has no
        // index, so a query per server would scan the collection per server.
        let mut voice_channels: HashMap<String, Vec<crate::Channel>> = HashMap::new();
        // Servers with a voice channel we could not decode: "exactly one"
        // cannot be decided for them, so they are skipped (fail closed).
        let mut undecodable: HashSet<String> = HashSet::new();

        let mut channels = db
            .col::<Document>("channels")
            .find(doc! { "voice": { "$exists": true } })
            .await
            .expect("Failed to fetch voice channels for the AFK backfill.");

        while let Some(result) = channels.next().await {
            // A cursor error must abort, not end the scan early: a missed
            // second match would turn an ambiguous server into a designated one.
            let document = result.expect("Failed to read a channel for the AFK backfill.");
            let server_id = document.get_str("server").ok().map(str::to_string);

            match from_document::<crate::Channel>(document) {
                Ok(channel) => {
                    if let Some(server_id) = channel.server() {
                        voice_channels
                            .entry(server_id.to_string())
                            .or_default()
                            .push(channel);
                    }
                }
                Err(error) => {
                    if let Some(server_id) = server_id {
                        warn!("AFK backfill: skipping server {server_id}, a channel failed to decode: {error}");
                        undecodable.insert(server_id);
                    }
                }
            }
        }

        let servers = db.col::<Document>("servers");
        let mut cursor = servers
            .find(doc! { "afk_channel_id": { "$exists": false } })
            .with_options(
                FindOptions::builder()
                    .projection(doc! { "_id": 1_i32, "afk_channel_id": 1_i32 })
                    .build(),
            )
            .await
            .expect("Failed to fetch servers for the AFK backfill.");

        let mut designated = 0_u32;
        while let Some(result) = cursor.next().await {
            let document = result.expect("Failed to read a server for the AFK backfill.");
            let server_id = document
                .get_str("_id")
                .expect("Server document without a string _id.")
                .to_string();

            if undecodable.contains(&server_id) {
                continue;
            }

            let Some(channels) = voice_channels.get(&server_id) else {
                continue;
            };

            let Some(channel_id) = afk_backfill_designation(
                &server_id,
                document.contains_key("afk_channel_id"),
                channels,
            ) else {
                continue;
            };

            // The "does not exist" condition is repeated in the update's
            // filter so a designation made between the read above and this
            // write (server_edit, channel_create) is never overwritten.
            let outcome = servers
                .update_one(
                    doc! { "_id": &server_id, "afk_channel_id": { "$exists": false } },
                    doc! { "$set": { "afk_channel_id": &channel_id } },
                )
                .await
                .expect("Failed to designate an AFK channel.");

            if outcome.modified_count == 1 {
                designated += 1;
                info!("AFK backfill: server {server_id} -> channel {channel_id}");
            }
        }

        info!("AFK backfill: designated {designated} server(s).");
    }

    if revision <= 73 {
        info!("Running migration [revision 73 / 06-10-2026]: Create server_audit_log collection, grant ViewAuditLog to roles that allow ManageServer");

        // Nothing in this block may panic: delta unwraps the migration at
        // boot, so a panic here crash-loops it. Every failure is logged and
        // skipped instead. A skipped grant fails closed: the owner still sees
        // the audit log, and an admin can grant the permission by hand.

        // Same idempotency contract as prior collection migrations;
        // mirrors init.rs. The index specs here MUST stay identical there.
        db.db().create_collection("server_audit_log").await.ok();

        if let Err(error) = db
            .db()
            .run_command(doc! {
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
        {
            error!("Failed to create server_audit_log indexes: {error}");
        }

        // ViewAuditLog (bit 14) is new, and no default carries it. Every
        // role that may already ManageServer gets it, so whoever manages a
        // server today can read its log; `view_audit_log_backfill_plan`
        // holds the rule. Bit 14 was reserved and unused until now, so any
        // value already carrying it got it by accident (an "every bit"
        // value). Those are counted first, read-only, and left alone.
        let servers = db.col::<Document>("servers");

        match servers
            .count_documents(doc! {
                "default_permissions": { "$bitsAllSet": VIEW_AUDIT_LOG_BIT }
            })
            .await
        {
            Ok(count) => info!("ViewAuditLog backfill: {count} server(s) already carried bit 14 in default_permissions."),
            Err(error) => warn!("ViewAuditLog backfill: could not count default_permissions already carrying bit 14: {error}"),
        }

        // The filter skips servers with no roles at all (the field is
        // omitted when empty). A `roles` that is present but not a document
        // still matches and is logged below.
        match servers
            .find(doc! { "roles": { "$exists": true, "$ne": {} } })
            .with_options(
                FindOptions::builder()
                    .projection(doc! { "roles": 1_i32 })
                    .build(),
            )
            .await
        {
            Err(error) => {
                error!("ViewAuditLog backfill: could not read servers, nothing granted: {error}")
            }
            Ok(mut cursor) => {
                let mut already_granted = 0_u64;
                let mut granted = 0_u64;
                let mut updated = 0_u64;

                while let Some(result) = cursor.next().await {
                    // A cursor error ends the scan: the servers it did not
                    // reach keep their roles as they are.
                    let document = match result {
                        Ok(document) => document,
                        Err(error) => {
                            error!("ViewAuditLog backfill: server scan failed, the rest are skipped: {error}");
                            break;
                        }
                    };

                    let Ok(server_id) = document.get_str("_id").map(str::to_string) else {
                        warn!("ViewAuditLog backfill: skipping a server without a string _id");
                        continue;
                    };

                    let Ok(roles) = document.get_document("roles") else {
                        warn!("ViewAuditLog backfill: skipping server {server_id}, its roles are not a document");
                        continue;
                    };

                    let plan = view_audit_log_backfill_plan(roles);
                    already_granted += plan.already_granted;
                    for (role_id, reason) in &plan.skipped {
                        warn!("ViewAuditLog backfill: skipping role {role_id} of server {server_id}: {reason}");
                    }

                    if plan.targets.is_empty() {
                        continue;
                    }

                    // The filter re-checks, at write time, that every target
                    // still allows ManageServer and does not deny it. That
                    // also requires its `a` to exist: `$bit` on a missing
                    // field creates it, which would turn a role deleted since
                    // the read into a nameless stub that no longer decodes.
                    // `$not` matches a missing `d`, which denies nothing. If
                    // any target no longer qualifies, nothing is written.
                    let mut filter = doc! { "_id": &server_id };
                    let mut bits = Document::new();
                    for (role_id, operand) in &plan.targets {
                        let allow = format!("roles.{role_id}.permissions.a");
                        let deny = format!("roles.{role_id}.permissions.d");
                        filter.insert(allow.clone(), doc! { "$bitsAllSet": MANAGE_SERVER_BIT });
                        filter.insert(deny, doc! { "$not": { "$bitsAnySet": MANAGE_SERVER_BIT } });
                        bits.insert(allow, doc! { "or": operand.clone() });
                    }

                    match servers.update_one(filter, doc! { "$bit": bits }).await {
                        Ok(outcome) if outcome.matched_count == 1 => {
                            updated += 1;
                            granted += plan.targets.len() as u64;
                        }
                        Ok(_) => warn!("ViewAuditLog backfill: skipping server {server_id}, it changed during the backfill"),
                        Err(error) => warn!("ViewAuditLog backfill: skipping server {server_id}, the update failed: {error}"),
                    }
                }

                info!("ViewAuditLog backfill: {already_granted} role(s) already carried bit 14.");
                info!("ViewAuditLog backfill: granted ViewAuditLog to {granted} role(s) across {updated} server(s).");
            }
        }
    }

    if revision <= 74 {
        info!("Running migration [revision 74 / 15-10-2026]: Create payment_events / payment_orders / cipher_numbers / cipher_memberships collections, seed cipher_numbers (payments + Cipher)");

        // Same idempotency contract as prior collection migrations. init.rs
        // calls the same two helpers, so the specs cannot drift.
        //
        // Unlike revision 73 this block panics on failure, as revision 71
        // does: the unique indexes are what stop one checkout session, one
        // payment intent or one order from being fulfilled twice, so delta
        // must not serve payments without them. A panic leaves the stored
        // revision at 74, so the next boot re-runs the whole block, and
        // every step in it is idempotent.
        for collection in PAYMENT_COLLECTIONS {
            db.db().create_collection(collection).await.ok();
        }

        create_payment_indexes(&db.db())
            .await
            .expect("Failed to create payments indexes.");

        seed_cipher_numbers_table(&db.db())
            .await
            .expect("Failed to seed cipher_numbers.");
    }

    // The dev-database trap (protected-channels rebase, design 2.7, audit
    // C5): a database that ran a pre-rebase protected-channels build stored
    // revision 74 after running ITS revision 73, so upstream's revision 73
    // (the `server_audit_log` collection, its indexes, the ViewAuditLog
    // grant) never ran, and from 74 on nothing runs it. Upstream's own 74
    // always has the collection (revision 73 creates it). Fails loud, before
    // revision 75, leaving the stored revision at 74.
    if revision == 74 {
        let audit_log = db
            .db()
            .list_collection_names()
            .filter(doc! { "name": "server_audit_log" })
            .await
            .expect("Failed to list collections for the revision 74 check.");
        if audit_log.is_empty() {
            panic!(
                "Migration refused: this database is stored at revision 74 but has no \
                 server_audit_log collection, so upstream revision 73 never ran on it (the \
                 dev-database trap: it ran a pre-rebase protected-channels build). Fix: set the \
                 migrations document's revision to 72 (db.migrations.updateOne({{}}, \
                 {{ $set: {{ revision: 72 }} }})) and restart, so revisions 72 to 75 run, or drop \
                 the database."
            );
        }
    }

    if revision <= 75 {
        info!("Running migration [revision 75 / 22-10-2026]: Key open MLS groups by (channel_id, kind); create channel_entitlements / channel_seats / channel_seat_lists collections; add the messages (channel, nonce) replay index (protected channels)");

        // Protected channels (docs/protected-channels-design.md 2.5, 2.7) add
        // Text MLS groups beside the Call groups, so "one open group per
        // channel" becomes "one open group per channel per kind". The three
        // steps run in this order so there is never a window without a
        // uniqueness guarantee on open groups: the old index stays in place
        // until the new one exists.
        //
        // Every step is safe to re-run: the backfill only matches documents
        // still lacking `kind`, createIndexes is a no-op when key, name and
        // options already match, and the drop tolerates IndexNotFound (an
        // earlier run already dropped it). Any other failure panics, so the
        // revision is not advanced and the whole block runs again.

        // 1. Backfill: every group created before this revision is a Call
        //    group (`MlsGroupKind::Call`, serialized "Call").
        db.col::<Document>("mls_groups")
            .update_many(
                doc! { "kind": { "$exists": false } },
                doc! { "$set": { "kind": "Call" } },
            )
            .await
            .expect("Failed to backfill mls_groups.kind.");

        // 2. Create the per-kind create-race arbitration. Mirrors init.rs.
        //    Safe on existing data: the old index already allowed at most one
        //    open group per channel, and all of them are now "Call".
        db.db()
            .run_command(doc! {
                "createIndexes": "mls_groups",
                "indexes": [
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
            .expect("Failed to create mls_groups open_channel_kind_group index.");

        // 3. Drop the old per-channel index. Left in place it would refuse a
        //    Text group in any channel that has an open Call group.
        let dropped = db
            .db()
            .run_command(doc! {
                "dropIndexes": "mls_groups",
                "index": "open_channel_group"
            })
            .await;
        if let Err(error) = dropped {
            // 27 = IndexNotFound: an earlier run of this block dropped it.
            let already_dropped = matches!(
                *error.kind,
                crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 27
            );
            if !already_dropped {
                panic!("Failed to drop mls_groups open_channel_group index: {error}");
            }
        }

        // Same idempotency contract as prior collection migrations; mirrors
        // init.rs. The specs here MUST stay identical to the copies there.
        db.db().create_collection("channel_entitlements").await.ok();
        db.db().create_collection("channel_seats").await.ok();
        db.db().create_collection("channel_seat_lists").await.ok();

        db.db()
            .run_command(doc! {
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
            .expect("Failed to create channel_entitlements indexes.");

        db.db()
            .run_command(doc! {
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
                    }
                ]
            })
            .await
            .expect("Failed to create channel_seats indexes.");

        // channel_seat_lists is keyed by `_id` (the channel id) only.

        // The durable replay guard on protected-channel messages
        // (docs/protected-channels-design.md 3.10), built from the same spec
        // as init.rs. The build scans all of `messages`, but only documents
        // carrying `encrypted` enter the partial index, so plaintext history
        // (whose nonces were never unique) cannot fail it. A re-run is a
        // no-op; a same-named index with any other key or options fails
        // createIndexes and panics, so the revision is not advanced over an
        // index that does not enforce this one.
        db.db()
            .run_command(doc! {
                "createIndexes": "messages",
                "indexes": [super::init::protected_nonce_index()]
            })
            .await
            .expect("Failed to create messages channel_nonce_encrypted_unique index.");
    }

    // The Prot ledger follows the protected-channels block (revision 75) as
    // its own top-level guard, never nested in it: a database already at 75
    // runs this block and the ones after it.
    if revision <= 76 {
        info!("Running migration [revision 76 / 22-10-2026]: Create prot_accounts / prot_ledger collections (Prot wallet ledger)");

        // Same contract as revision 74: panics on failure (the unique key index is what stops a
        // posting from being applied twice), and every step is idempotent, so the next boot
        // re-runs the whole block.
        for collection in PROT_COLLECTIONS {
            db.db().create_collection(collection).await.ok();
        }

        create_prot_indexes(&db.db())
            .await
            .expect("Failed to create Prot indexes.");
    }

    // Follows the Prot ledger block (revision 76) as its own top-level guard:
    // a database already at 77 runs this block and then the S2 78 block.
    if revision <= 77 {
        info!("Running migration [revision 77 / 01-11-2026]: Create e2ee_removed_devices collection (E2EE device removal tombstones)");

        // Multi-device plan D8. Same idempotency contract as prior collection
        // migrations, from the same spec as init.rs. A failed createIndexes
        // panics, so the revision is not advanced without the index.
        db.db()
            .create_collection(super::init::E2EE_REMOVED_DEVICES_COLLECTION)
            .await
            .ok();

        db.db()
            .run_command(doc! {
                "createIndexes": super::init::E2EE_REMOVED_DEVICES_COLLECTION,
                "indexes": [super::init::e2ee_removed_devices_index()]
            })
            .await
            .expect("Failed to create e2ee_removed_devices index.");
    }

    // Protected channels S2 = 78/79, after add-device (77/78) and S5a
    // (76/77). A top-level sibling after add-device's revision 77 block, so
    // a database at 78 runs only this block (design 2.7).
    if revision <= 78 {
        info!("Running migration [revision 78 / 26-10-2026]: Add the channel_seats active-seat sweep index and the mls_commits Text Welcome lookup index (protected channels S2)");

        // Indexes only: every S2 field is an additive serde default
        // (docs/protected-channels-design.md 2.7 "S2 migration block").
        // Built from the same specs as init.rs, because the test database is
        // not migrated. Both collections exist from revisions 75 and 55, and
        // createIndexes would create them anyway. A re-run is a no-op when
        // key, name and options already match; a same-named index with any
        // other key, or this key under another name, fails createIndexes and
        // panics, so the revision is not advanced over it.
        db.db()
            .run_command(doc! {
                "createIndexes": "channel_seats",
                "indexes": [super::init::active_seats_index()]
            })
            .await
            .expect("Failed to create channel_seats active_seats_by_channel index.");

        db.db()
            .run_command(doc! {
                "createIndexes": "mls_commits",
                "indexes": [super::init::text_welcome_index()]
            })
            .await
            .expect("Failed to create mls_commits text_welcome_lookup index.");
    }

    // The Prot fuel tanks (S5b) follow the protected-channels S2 block as
    // their own top-level guard. 77 is e2ee add-device's and 78
    // protected-channels S2's; a database at 79 runs this block and S4's.
    //
    // Migration chain (steward renumber, 2026-11-02): add-device `<= 77` /
    // 78, S2 `<= 78` / 79, this block `<= 79` / 80, S4 `<= 80` / 81, S6
    // `<= 81` / 82. Blocks land in ascending number, and a block is never
    // numbered at or below the LATEST_REVISION of anything already landed
    // or deployed. Further renumbering is the steward's alone; it touches
    // only this guard, LATEST_REVISION, the latest-revision pin and the
    // `revision_79_*` test names and literals.
    if revision <= 79 {
        info!("Running migration [revision 79 / 01-11-2026]: Create Prot tank, goal and pledge collections (Prot fuel tanks)");

        // Same contract as revision 76: panics on failure (the unique target
        // and open-goal keys are what stop a second tank or a second open
        // goal), and every step is idempotent, so the next boot re-runs the
        // whole block.
        for collection in PROT_TANK_COLLECTIONS {
            db.db().create_collection(collection).await.ok();
        }

        create_prot_tank_indexes(&db.db())
            .await
            .expect("Failed to create Prot tank indexes.");
    }

    // Protected channels S4 = 80/81, assigned by the steward (design 2.7 "S4
    // migration block": S2 78/79, S5b 79/80, S4 80/81). A top-level sibling
    // after S5b's revision 79 block, so a database at 80 runs only this
    // block.
    if revision <= 80 {
        info!("Running migration [revision 80 / 12-11-2026]: Create the mls_history_links collection with its history_links_by_holder index, and the server_legal_holds and history_wipe_leases collections (protected channels S4)");

        // Three new collections; every other S4 field is an additive serde
        // default (docs/protected-channels-design.md 2.7 "S4 migration
        // block"). An earlier run of this block may have created any of
        // them, so only NamespaceExists is tolerated; any other failure
        // panics, so the revision is not advanced.
        for collection in [
            "mls_history_links",
            "server_legal_holds",
            "history_wipe_leases",
        ] {
            if let Err(error) = db.db().create_collection(collection).await {
                // 48 = NamespaceExists.
                let exists = matches!(
                    *error.kind,
                    crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 48
                );
                if !exists {
                    panic!("Failed to create {collection} collection: {error}");
                }
            }
        }

        // server_legal_holds is keyed by `_id` (the server id) only, and
        // history_wipe_leases by `_id` (the channel id) only.

        // Built from the same spec as init.rs, because the test database is
        // not migrated. A re-run is a no-op when key, name and options
        // already match; a same-named index with any other key, or this key
        // under another name, fails createIndexes and panics, so the revision
        // is not advanced over it.
        db.db()
            .run_command(doc! {
                "createIndexes": "mls_history_links",
                "indexes": [super::init::history_links_index()]
            })
            .await
            .expect("Failed to create mls_history_links history_links_by_holder index.");
    }

    // Prot in-app purchases (S6) follow the earlier Prot blocks as their own
    // top-level guard; a database at 78..=81 runs only the blocks above it
    // that it has not run.
    if revision <= 81 {
        info!("Running migration [revision 81 / 02-11-2026]: Create prot_store_intents / prot_store_purchases / prot_store_cursors collections (Prot in-app purchases)");

        // Same contract as revision 76: panics on failure (the unique token
        // index is what makes an intent token one-time), and every step is
        // idempotent, so the next boot re-runs the whole block.
        for collection in PROT_STORE_COLLECTIONS {
            db.db().create_collection(collection).await.ok();
        }

        create_prot_store_indexes(&db.db())
            .await
            .expect("Failed to create Prot store indexes.");
    }

    // Passkeys. Slot reserved with the merge steward: it follows the
    // protected-servers chain (S2 78, S5b 79, S4 80, S6 81) as its own
    // top-level guard, and protected channels S3 (83) follows it. The
    // number lives in this guard and in the guard-count pin of
    // `afk_backfill_tests`; the passkeys tests find the block by its content.
    //
    // This block creates the passkeys collection and its indexes, nothing
    // else. It does not mark existing accounts as having no password: the
    // stored data cannot tell an account created through Google or Apple
    // from a password account that linked one later, and a wrongly marked
    // account would have its real password refused. Only accounts created
    // through OAuth from now on get the flag, at creation.
    if revision <= 82 {
        info!("Running migration [passkeys / 22-11-2026]: Create passkeys collection");

        // Same contract as the collection migrations above: every step is
        // idempotent and a failure panics, so the revision is not advanced
        // without the unique credential_id index, and the next boot re-runs
        // the whole block.
        db.db()
            .create_collection(super::init::PASSKEYS_COLLECTION)
            .await
            .ok();

        db.db()
            .run_command(doc! {
                "createIndexes": super::init::PASSKEYS_COLLECTION,
                "indexes": super::init::passkeys_indexes()
            })
            .await
            .expect("Failed to create passkeys indexes.");
    }

    // Protected channels S3 = 83/84, assigned by the steward after
    // passkeys' 82/83. A top-level sibling after every earlier block, so a
    // database at 83 runs only this block.
    if revision <= 83 {
        info!("Running migration [revision 83 / 27-11-2026]: Create protected_channel_blobs / protected_channel_storage / protected_channel_egress collections (protected channels S3)");

        // Collections and indexes only: no existing document changes. The
        // collections are created up front because every blob write runs in
        // a multi-document transaction. `protected_channel_egress` carries a
        // TTL index, so its day counters expire on their own. An earlier run
        // of this block may have created any of them, so only NamespaceExists
        // is tolerated; any other failure panics, so the revision is not
        // advanced. The indexes come from the same helpers as init.rs; a
        // re-run is a no-op, and a same-named index with another spec fails
        // createIndexes and panics.
        for collection in PROTECTED_BLOB_COLLECTIONS {
            if let Err(error) = db.db().create_collection(collection).await {
                // 48 = NamespaceExists.
                let exists = matches!(
                    *error.kind,
                    crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 48
                );
                if !exists {
                    panic!("Failed to create {collection} collection: {error}");
                }
            }
        }

        create_protected_blob_indexes(&db.db())
            .await
            .expect("Failed to create protected channel blob indexes.");

        create_protected_egress_indexes(&db.db())
            .await
            .expect("Failed to create protected channel egress indexes.");
    }

    // Timed (disappearing) plain DM messages: the message_expiries side
    // collection. Its own top-level guard, numbered 84 (LATEST 85), after
    // protected channels S3's block 83. `message_expiries_migration_tests`
    // fails if any guard from 72 up to this one is missing or repeated, so
    // the chain can never ship with a gap. The number lives in this guard,
    // LATEST_REVISION, the latest-revision pin and the literals in that
    // test module. The message rows themselves need nothing: `ephemeral` is
    // an additive optional field.
    if revision <= 84 {
        info!("Running migration [message_expiries / 02-12-2026]: Create message_expiries collection with its (state, expires_at) index");

        // Same contract as the collection migrations above: every step is
        // idempotent and a failure to build the index panics, so the
        // revision is not advanced without the index the expiry task
        // claims through, and the next boot re-runs the whole block.
        db.db()
            .create_collection(super::init::MESSAGE_EXPIRIES_COLLECTION)
            .await
            .ok();

        db.db()
            .run_command(doc! {
                "createIndexes": super::init::MESSAGE_EXPIRIES_COLLECTION,
                "indexes": super::init::message_expiries_indexes()
            })
            .await
            .expect("Failed to create message_expiries indexes.");
    }

    // Encrypted direct-message marks. Its own top-level guard, numbered
    // 85 (LATEST 86), after message_expiries' block 84. The number lives
    // in this guard, LATEST_REVISION, the latest-revision pin and the
    // literals in `e2ee_dm_marks_migration_tests`.
    //
    // This block creates the e2ee_dm_marks collection with its recipients
    // index and sets `has_devices` on every account that has at least one
    // published E2EE device, nothing else. Accounts without a device are
    // left as they are: a missing flag reads as false.
    if revision <= 85 {
        info!("Running migration [e2ee_dm_marks / 03-12-2026]: Create e2ee_dm_marks collection with its recipients index, set has_devices on accounts with an E2EE device");

        // Same contract as the collection migrations above: every step is
        // idempotent and a failure panics, so the revision is not advanced
        // without the index or the backfill, and the next boot re-runs the
        // whole block.
        db.db()
            .create_collection(super::init::E2EE_DM_MARKS_COLLECTION)
            .await
            .ok();

        db.db()
            .run_command(doc! {
                "createIndexes": super::init::E2EE_DM_MARKS_COLLECTION,
                "indexes": [super::init::e2ee_dm_marks_index()]
            })
            .await
            .expect("Failed to create e2ee_dm_marks recipients index.");

        // Every account with an identity row (e2ee_identity, one row per
        // published device)
        let user_ids: Vec<String> = db
            .col::<Document>("e2ee_identity")
            .distinct("user_id", doc! {})
            .await
            .expect("Failed to read the accounts with an E2EE device.")
            .into_iter()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect();

        for chunk in user_ids.chunks(1000) {
            db.col::<Document>("users")
                .update_many(
                    doc! { "_id": { "$in": chunk } },
                    doc! { "$set": { "has_devices": true } },
                )
                .await
                .expect("Failed to set has_devices on accounts with an E2EE device.");
        }
    }

    // Guest accounts = 86/87. Reserved as 87/88 behind Slim M5; the merge
    // steward renumbered it down at land (2026-12-07) because M5 had not
    // been built. The next migration takes `<= 87` / 88.
    //
    // A renumber is the steward's alone; it touches only this guard,
    // LATEST_REVISION, the latest-revision pin, and the `revision_86_*` test
    // names and literals (the 86 count in the guard-count pin of
    // `afk_backfill_tests`, the stored revisions and the `migration_rev86_*`
    // database names in `tests`, and the revision named in the doc comment
    // of `create_guest_indexes` and in init.rs). `guest_migration_tests`
    // finds this block by its content and needs no edit.
    if revision <= 86 {
        info!("Running migration [revision 86 / 04-12-2026]: Create the sparse guest_expires_at and guest_server indexes on users (guest accounts)");

        // Indexes only: no document changes, and no collection is created
        // (`users` always exists). Same contract as revision 83: the indexes
        // come from the same helper as init.rs, a re-run is a no-op, and a
        // failure (a same-named index with another spec included) panics, so
        // the revision is not advanced without them.
        create_guest_indexes(&db.db())
            .await
            .expect("Failed to create guest indexes.");
    }

    // E2EE attachments phase 4 slice 2 (chunked uploads) = 87/88, after
    // guest accounts' 86/87. The number lives in this guard,
    // LATEST_REVISION, the latest-revision pin, the 87 count in the
    // guard-count pin of `afk_backfill_tests` and the `revision_88_*` test
    // in `tests`.
    if revision <= 87 {
        info!("Running migration [revision 87 / 11-12-2026]: Create protected_upload_releases with its TTL index, the chunked reservation index on protected_channel_blobs and the path index on upload_sessions (phase 4 slice 2)");

        // Collections and indexes only: no existing document changes. The
        // release counters are written inside the blob transactions, so
        // their collection is created up front; an earlier run may have
        // created it, so only NamespaceExists is tolerated. The indexes come
        // from shared helpers (the blob one is the S3 helper, which init.rs
        // also calls); a re-run is a no-op, and a same-named index with
        // another spec fails createIndexes and panics, so the revision is
        // not advanced without them.
        if let Err(error) = db
            .db()
            .create_collection(PROTECTED_UPLOAD_RELEASES_COLLECTION)
            .await
        {
            // 48 = NamespaceExists.
            let exists = matches!(
                *error.kind,
                crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 48
            );
            if !exists {
                panic!(
                    "Failed to create {PROTECTED_UPLOAD_RELEASES_COLLECTION} collection: {error}"
                );
            }
        }

        create_protected_blob_indexes(&db.db())
            .await
            .expect("Failed to create the chunked reservation index.");

        create_protected_upload_release_indexes(&db.db())
            .await
            .expect("Failed to create protected upload release indexes.");

        create_upload_session_indexes(&db.db())
            .await
            .expect("Failed to create upload session indexes.");
    }

    // E2EE attachments phase 4 slice 3 (ack and retention) = 88/89, after
    // slice 2's 87/88. The number lives in this guard, LATEST_REVISION, the
    // latest-revision pin, the 88 count in the guard-count pin of
    // `afk_backfill_tests` and the `revision_89_*` test in `tests`.
    if revision <= 88 {
        info!("Running migration [revision 88 / 13-12-2026]: Create e2ee_day_counters with its TTL index, the chunked expiry and uploader indexes on e2ee_blobs and the expiry and protected state indexes on upload_sessions (phase 4 slice 3)");

        // One collection and indexes only: no existing document changes and
        // no backfill. The counters are written by upserts, which would
        // create the collection without its TTL index, so it is created up
        // front; an earlier run may have created it, so only
        // NamespaceExists is tolerated. The indexes come from the helper
        // init.rs also calls; a re-run is a no-op, and an index with the
        // same name or key under another spec fails createIndexes and
        // panics, so the revision is not advanced without them.
        if let Err(error) = db
            .db()
            .create_collection(E2EE_DAY_COUNTERS_COLLECTION)
            .await
        {
            // 48 = NamespaceExists.
            let exists = matches!(
                *error.kind,
                crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 48
            );
            if !exists {
                panic!("Failed to create {E2EE_DAY_COUNTERS_COLLECTION} collection: {error}");
            }
        }

        create_e2ee_retention_indexes(&db.db())
            .await
            .expect("Failed to create the e2ee retention indexes.");
    }

    // Push follows the notification setting. Its own top-level guard,
    // numbered 89, after phase 4 slice 3's block 88. The number
    // lives in this guard, LATEST_REVISION, the latest-revision pin and the
    // literals in `notification_prefs_migration_tests`; renumbering is the
    // steward's.
    //
    // This block creates the notification_prefs collection with its two
    // indexes and builds a row from every stored `notifications` setting,
    // nothing else. user_settings is only read.
    if revision <= 89 {
        info!("Running migration [revision 89 / 22-12-2026]: Create notification_prefs with its all_servers and all_channels indexes and build a row from every stored notifications setting");

        // Every step is idempotent. A failed index or an unreadable
        // user_settings cursor panics, so the revision is not advanced and
        // the next boot re-runs the whole block. One row that fails to
        // build or write is logged and skipped (the user's next settings
        // write rebuilds it): a single bad setting must not stop delta from
        // starting. A row is replaced, never merged, so a re-run writes the
        // same rows. An earlier run may have created the collection, so
        // only NamespaceExists is tolerated.
        if let Err(error) = db
            .db()
            .create_collection(super::init::NOTIFICATION_PREFS_COLLECTION)
            .await
        {
            // 48 = NamespaceExists.
            let exists = matches!(
                *error.kind,
                crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 48
            );
            if !exists {
                panic!("Failed to create notification_prefs collection: {error}");
            }
        }

        db.db()
            .run_command(doc! {
                "createIndexes": super::init::NOTIFICATION_PREFS_COLLECTION,
                "indexes": super::init::notification_prefs_indexes()
            })
            .await
            .expect("Failed to create notification_prefs indexes.");

        let (written, skipped) = backfill_notification_prefs(db, crate::now_ms())
            .await
            .expect("Failed to read user_settings for notification_prefs.");
        info!("notification_prefs: {written} rows written, {skipped} rows skipped");
    }

    // Sloga TV = 90/91. The number lives in this guard, LATEST_REVISION, the
    // latest-revision pin, the 90 count in the guard-count pin of
    // `afk_backfill_tests` and the `revision_91_*` tests in `tests`.
    if revision <= 90 {
        info!("Running migration [revision 90 / 25-12-2026]: Create the Sloga TV collections with their indexes");

        // Collections and indexes only: no existing document changes and no
        // backfill. An earlier run may have created a collection, so only
        // NamespaceExists is tolerated. The indexes come from the helper
        // init.rs also calls; a re-run is a no-op, and an index with the
        // same name or key under another spec fails createIndexes and
        // panics, so the revision is not advanced without them.
        for collection in TV_COLLECTIONS {
            if let Err(error) = db.db().create_collection(collection).await {
                // 48 = NamespaceExists.
                let exists = matches!(
                    *error.kind,
                    crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 48
                );
                if !exists {
                    panic!("Failed to create {collection} collection: {error}");
                }
            }
        }

        create_tv_indexes(&db.db())
            .await
            .expect("Failed to create Sloga TV indexes.");
    }

    // RENUMBER AT MERGE: 91 is the first free block on this base (Sloga TV =
    // 90/91). The number lives in this guard, LATEST_REVISION, the
    // latest-revision pin and the `revision_92_*` tests.
    if revision <= 91 {
        info!("Running migration [revision 91 / 27-12-2026]: Create the Protected server collections with their indexes");

        // Collections and indexes only: no existing document changes. An
        // earlier run may have created a collection, so only NamespaceExists
        // is tolerated. The indexes come from the helper init.rs also calls.
        for collection in PROTECTED_SERVER_COLLECTIONS {
            if let Err(error) = db.db().create_collection(collection).await {
                // 48 = NamespaceExists.
                let exists = matches!(
                    *error.kind,
                    crate::mongodb::error::ErrorKind::Command(ref command) if command.code == 48
                );
                if !exists {
                    panic!("Failed to create {collection} collection: {error}");
                }
            }
        }

        create_protected_server_indexes(&db.db())
            .await
            .expect("Failed to create Protected server indexes.");
    }

    // At every start, not only in the block above: rows of these collections
    // are removed by their expiry indexes alone, so a database that ever
    // passed that revision without them gets them here. A no-op when they
    // exist. An index that can't be built is reported and nothing more: the
    // server must start without it.
    keep_protected_server_indexes(&db.db()).await;

    // Reminder to update LATEST_REVISION when adding new migrations.
    LATEST_REVISION.max(revision)
}

/// The row a stored `notifications` setting (`[timestamp, "<json>"]`)
/// becomes: `None` when the value is not that shape, is not a JSON object,
/// or holds nothing but defaults (no row is the same as all defaults)
pub(crate) fn notification_prefs_row(
    user_id: &str,
    stored: &Bson,
    now_ms: i64,
) -> Option<crate::NotificationPrefs> {
    let raw = stored.as_array()?.get(1)?.as_str()?;
    crate::NotificationPrefs::from_settings_json(user_id, raw, now_ms)
        .filter(|prefs| !prefs.is_default())
}

/// Build a notification_prefs row from every user_settings document that
/// stores a `notifications` key (revision 89). Returns how many rows were
/// written and how many failed to read or write (each logged and skipped).
/// Only a failure to open the cursor is an error. Rows are replaced whole,
/// so running it twice writes the same rows
pub(crate) async fn backfill_notification_prefs(
    db: &MongoDb,
    now_ms: i64,
) -> Result<(usize, usize), crate::mongodb::error::Error> {
    let mut cursor = db
        .col::<Document>("user_settings")
        .find(doc! { "notifications": { "$exists": true } })
        .projection(doc! { "notifications": 1_i32 })
        .await?;

    let prefs = db.col::<crate::NotificationPrefs>(super::init::NOTIFICATION_PREFS_COLLECTION);
    let (mut written, mut skipped) = (0, 0);
    while let Some(row) = cursor.next().await {
        let row = match row {
            Ok(row) => row,
            Err(error) => {
                warn!("notification_prefs backfill: unreadable user_settings row: {error}");
                skipped += 1;
                continue;
            }
        };
        let Ok(user_id) = row.get_str("_id") else {
            continue;
        };
        let Some(stored) = row.get("notifications") else {
            continue;
        };
        let Some(built) = notification_prefs_row(user_id, stored, now_ms) else {
            continue;
        };

        match prefs
            .replace_one(doc! { "_id": user_id }, &built)
            .with_options(
                crate::mongodb::options::ReplaceOptions::builder()
                    .upsert(true)
                    .build(),
            )
            .await
        {
            Ok(_) => written += 1,
            Err(error) => {
                warn!("notification_prefs backfill: row for {user_id} not written: {error}");
                skipped += 1;
            }
        }
    }

    Ok((written, skipped))
}

/// The payments + Cipher collections (revision 74). Created by both the
/// migration and `init.rs`.
pub const PAYMENT_COLLECTIONS: [&str; 4] = [
    "payment_events",
    "payment_orders",
    "cipher_numbers",
    "cipher_memberships",
];

/// The Prot collections (revision 76). Created by both the migration and `init.rs`. Never grown:
/// block 76 may already have run, so S5b's collections are `PROT_TANK_COLLECTIONS` (revision 79).
pub const PROT_COLLECTIONS: [&str; 2] = ["prot_accounts", "prot_ledger"];

/// The Prot fuel tank collections (revision 79). Created by both the migration and `init.rs`.
pub const PROT_TANK_COLLECTIONS: [&str; 6] = [
    "prot_pledges",
    "prot_tanks",
    "prot_goals",
    "prot_notices",
    "prot_contributor_prefs",
    "prot_runtime",
];

/// The Prot in-app purchase collections (revision 81). Created by both the migration and `init.rs`.
pub const PROT_STORE_COLLECTIONS: [&str; 3] = [
    "prot_store_intents",
    "prot_store_purchases",
    "prot_store_cursors",
];

/// The protected channel file collections (revision 83). Created by both the migration and
/// `init.rs`.
pub const PROTECTED_BLOB_COLLECTIONS: [&str; 3] = [
    "protected_channel_blobs",
    "protected_channel_storage",
    "protected_channel_egress",
];

/// The daily release counters of chunked protected uploads (revision 87)
pub const PROTECTED_UPLOAD_RELEASES_COLLECTION: &str = "protected_upload_releases";

/// The daily E2EE attachment counters (revision 88)
pub const E2EE_DAY_COUNTERS_COLLECTION: &str = "e2ee_day_counters";

/// The Protected server collections (revision 91). Created by both the migration and `init.rs`.
pub const PROTECTED_SERVER_COLLECTIONS: [&str; 6] = [
    "server_protections",
    "server_slots",
    "channel_reservations",
    "server_seat_requests",
    "protected_server_storage",
    "protected_server_egress",
];

/// The Sloga TV collections (revision 90). Created by both the migration and `init.rs`.
pub const TV_COLLECTIONS: [&str; 6] = [
    "tv_servers",
    "tv_shares",
    "tv_requests",
    "tv_pairings",
    "tv_devices",
    "tv_certificates",
];

/// Revision 76: the Prot indexes, shared by the migration and `init.rs` (same shape as
/// create_payment_indexes). Re-running is a no-op.
///
/// `prot_accounts` needs nothing beyond `_id`: accounts are only ever read
/// and written by id.
pub async fn create_prot_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "prot_ledger",
        "indexes": [
            // ENFORCES one row per idempotency key: a posting retried after
            // a crash, a duplicate webhook or a second sweep finds the row
            // it already wrote instead of moving the Prot twice.
            {
                "key": {
                    "key": 1_i32
                },
                "name": "prot_ledger_key_unique",
                "unique": true
            },
            // Serves an account's history, newest first (the debit side).
            {
                "key": {
                    "debit": 1_i32,
                    "_id": -1_i32
                },
                "name": "prot_ledger_debit_id"
            },
            // Serves an account's history, newest first (the credit side).
            {
                "key": {
                    "credit": 1_i32,
                    "_id": -1_i32
                },
                "name": "prot_ledger_credit_id"
            },
            // Serves the purchase hold: an account's recent credits of a
            // kind, by time.
            {
                "key": {
                    "credit": 1_i32,
                    "kind": 1_i32,
                    "created_at": 1_i32
                },
                "name": "prot_ledger_credit_kind_created"
            },
            // Serves the rows of one payment order (credit, clawback).
            // Partial: most rows have no order.
            {
                "key": {
                    "ref.order_id": 1_i32
                },
                "name": "prot_ledger_order",
                "partialFilterExpression": {
                    "ref.order_id": { "$type": "string" }
                }
            },
            // Serves the rows of one Cipher membership (what the founding
            // Prot sync has posted). Partial for the same reason.
            {
                "key": {
                    "ref.membership_order_id": 1_i32
                },
                "name": "prot_ledger_membership",
                "partialFilterExpression": {
                    "ref.membership_order_id": { "$type": "string" }
                }
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 79: the Prot fuel tank indexes, shared by the migration and `init.rs` (same shape as
/// create_prot_indexes). Re-running is a no-op.
///
/// `prot_notices`, `prot_contributor_prefs` and `prot_runtime` need nothing beyond `_id`: each is
/// only ever read and written by id.
pub async fn create_prot_tank_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "prot_ledger",
        "indexes": [
            // Serves a tank's history, newest first. Partial: most rows
            // have no tank.
            {
                "key": {
                    "ref.tank_id": 1_i32,
                    "_id": -1_i32
                },
                "name": "prot_ledger_tank_id",
                "partialFilterExpression": {
                    "ref.tank_id": { "$type": "string" }
                }
            },
            // Serves a tank's rows debited from one account, oldest first
            // (one contributor's lots). Partial for the same reason.
            {
                "key": {
                    "ref.tank_id": 1_i32,
                    "debit": 1_i32,
                    "created_at": 1_i32
                },
                "name": "prot_ledger_tank_debit_created",
                "partialFilterExpression": {
                    "ref.tank_id": { "$type": "string" }
                }
            },
            // Serves the rows of one pledge (hold, capture, returns,
            // clawback). Partial: most rows have no pledge.
            {
                "key": {
                    "ref.pledge_id": 1_i32
                },
                "name": "prot_ledger_pledge",
                "partialFilterExpression": {
                    "ref.pledge_id": { "$type": "string" }
                }
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "prot_pledges",
        "indexes": [
            // Serves a goal's pledges in a state (capture, returns, the
            // pledge drain).
            {
                "key": {
                    "goal_id": 1_i32,
                    "state": 1_i32
                },
                "name": "prot_pledges_goal_state"
            },
            // Serves a user's pledges in a state, newest first (account
            // deletion, the clawback drain).
            {
                "key": {
                    "user_id": 1_i32,
                    "state": 1_i32,
                    "_id": -1_i32
                },
                "name": "prot_pledges_user_state"
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "prot_tanks",
        "indexes": [
            // ENFORCES one tank per target: a launch retried after a crash
            // finds the tank it already made instead of making a second.
            {
                "key": {
                    "target_key": 1_i32
                },
                "name": "prot_tanks_target_unique",
                "unique": true
            },
            // Serves the clock's due burns: a stage, oldest unbilled day
            // first.
            {
                "key": {
                    "stage": 1_i32,
                    "next_burn_day": 1_i32
                },
                "name": "prot_tanks_stage_next_burn"
            },
            // Serves the clock's paging over the tanks in a stage.
            {
                "key": {
                    "stage": 1_i32,
                    "_id": 1_i32
                },
                "name": "prot_tanks_stage_id"
            },
            // Serves the purge passes over ended tanks.
            {
                "key": {
                    "stage": 1_i32,
                    "purge_passes": 1_i32,
                    "_id": 1_i32
                },
                "name": "prot_tanks_stage_purge"
            },
            // Serves a server's tanks (server delete, ownership transfer).
            {
                "key": {
                    "server_id": 1_i32
                },
                "name": "prot_tanks_server"
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "prot_goals",
        "indexes": [
            // Serves the goals sweep: open goals past their deadline.
            {
                "key": {
                    "state": 1_i32,
                    "deadline_at": 1_i32
                },
                "name": "prot_goals_state_deadline"
            },
            // Serves the goals sweep: funded goals past their launch window.
            {
                "key": {
                    "state": 1_i32,
                    "launch_deadline_at": 1_i32
                },
                "name": "prot_goals_state_launch_deadline"
            },
            // Serves the goals sweep: the 7-day returns after a launch.
            {
                "key": {
                    "state": 1_i32,
                    "launched_at": 1_i32
                },
                "name": "prot_goals_state_launched"
            },
            // Serves a server's goals in a state.
            {
                "key": {
                    "server_id": 1_i32,
                    "state": 1_i32
                },
                "name": "prot_goals_server_state"
            },
            // Serves a tank's upgrade goals in a state. Partial: launch
            // goals have no tank until they launch.
            {
                "key": {
                    "tank_id": 1_i32,
                    "state": 1_i32
                },
                "name": "prot_goals_tank_state",
                "partialFilterExpression": {
                    "tank_id": { "$type": "string" }
                }
            },
            // ENFORCES one open launch goal per server and one open upgrade
            // goal per tank. Partial: the key is unset once a goal closes,
            // so closed goals never collide.
            {
                "key": {
                    "open_key": 1_i32
                },
                "name": "prot_goals_open_key_unique",
                "unique": true,
                "partialFilterExpression": {
                    "open_key": { "$type": "string" }
                }
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 81: the Prot in-app purchase indexes, shared by the migration and `init.rs` (same
/// shape as create_prot_tank_indexes). Re-running is a no-op.
///
/// `prot_store_cursors` needs nothing beyond `_id`: each cursor is only ever read and written by
/// id. There is no index on `apple.original_transaction_id`: for a consumable it equals the
/// transaction id, which is already in `_id`, and it is stored for support only.
pub async fn create_prot_store_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "prot_store_intents",
        "indexes": [
            // ENFORCES one intent per token: a store purchase names its
            // intent by this token, so two intents must never share one.
            {
                "key": {
                    "token": 1_i32
                },
                "name": "prot_store_intents_token_unique",
                "unique": true
            },
            // Serves a user's intents in a state (the open-intent cap,
            // account deletion).
            {
                "key": {
                    "user_id": 1_i32,
                    "state": 1_i32
                },
                "name": "prot_store_intents_user_state"
            },
            // Serves the expiry pass: open intents past their expiry.
            {
                "key": {
                    "state": 1_i32,
                    "expires_at": 1_i32
                },
                "name": "prot_store_intents_state_expires"
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "prot_store_purchases",
        "indexes": [
            // Serves a user's purchases, newest first (history, account
            // deletion).
            {
                "key": {
                    "user_id": 1_i32,
                    "created_at": -1_i32
                },
                "name": "prot_store_purchases_user_created"
            },
            // Serves the reconcile: one store's rows in a state, oldest
            // first.
            {
                "key": {
                    "state": 1_i32,
                    "store": 1_i32,
                    "created_at": 1_i32
                },
                "name": "prot_store_purchases_state_store"
            },
            // Serves the staff work items, newest first. Partial: most rows
            // need no action.
            {
                "key": {
                    "needs_action": 1_i32,
                    "updated_at": -1_i32
                },
                "name": "prot_store_purchases_needs_action",
                "partialFilterExpression": {
                    "needs_action": { "$type": "string" }
                }
            },
            // Serves the Play credits not yet consumed (the held figure, the
            // consume retry). A partial filter cannot select a missing
            // field, so a credited Play row carries `unconsumed: true` until
            // the server consumes it, and the field is unset then.
            {
                "key": {
                    "unconsumed": 1_i32,
                    "user_id": 1_i32,
                    "credited_at": 1_i32
                },
                "name": "prot_store_purchases_unconsumed",
                "partialFilterExpression": {
                    "unconsumed": { "$eq": true }
                }
            },
            // Serves a tester's sandbox purchases (the sandbox cap).
            // Partial: production rows never need it.
            {
                "key": {
                    "user_id": 1_i32,
                    "environment": 1_i32,
                    "state": 1_i32
                },
                "name": "prot_store_purchases_sandbox_user",
                "partialFilterExpression": {
                    "environment": "Sandbox"
                }
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 83: the protected channel file indexes, shared by the migration and `init.rs` (same
/// shape as create_prot_store_indexes). Re-running is a no-op. Revision 87 added the chunked
/// reservation index and runs this helper again, so a database past 83 gets it too.
///
/// `protected_channel_storage` needs nothing beyond `_id`: each document is keyed by its channel
/// id, and only ever read and written by it or paged in its order.
pub async fn create_protected_blob_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "protected_channel_blobs",
        "indexes": [
            // Serves a channel's blobs in a state (channel delete, recount).
            {
                "key": {
                    "channel_id": 1_i32,
                    "state": 1_i32
                },
                "name": "protected_channel_blobs_channel_state"
            },
            // Serves the blobs of one message (claim, message delete).
            // Sparse: a blob has no message until it is attached.
            {
                "key": {
                    "message_id": 1_i32
                },
                "name": "protected_channel_blobs_message",
                "sparse": true
            },
            // Serves the sweep and the reconciler: blobs in a state, oldest
            // update first, then by id (bulk marks give many blobs one
            // `updated_at`; without the id every page would sort).
            {
                "key": {
                    "state": 1_i32,
                    "updated_at": 1_i32,
                    "_id": 1_i32 // the cursor's tie-break
                },
                "name": "protected_channel_blobs_state_updated_id"
            },
            // Serves the share cap: one uploader's live bytes in a channel.
            {
                "key": {
                    "channel_id": 1_i32,
                    "uploader_user_id": 1_i32,
                    "state": 1_i32
                },
                "name": "protected_channel_blobs_channel_uploader_state"
            },
            // Revision 87: serves the idle pass over chunked reservations,
            // `Reserved` rows by `reserved_until`, then by id (the cursor's
            // tie-break). Partial: only a chunked row carries
            // `reserved_until`.
            {
                "key": {
                    "state": 1_i32,
                    "reserved_until": 1_i32,
                    "_id": 1_i32
                },
                "name": "protected_channel_blobs_chunked_reserved_until",
                "partialFilterExpression": {
                    "chunked": true
                }
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 87: the TTL index of `protected_upload_releases`. Re-running is a no-op.
///
/// Each document is one uploader's released chunked-upload bytes in one channel for one UTC day,
/// keyed by `ProtectedUploadRelease::key` and read and written only by that id. As for the egress
/// counters, the TTL index removes a day once its `expires_at` (the end of the day plus two days)
/// has passed, which MongoDB only does for a BSON date.
pub async fn create_protected_upload_release_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": PROTECTED_UPLOAD_RELEASES_COLLECTION,
        "indexes": [
            {
                "key": {
                    "expires_at": 1_i32
                },
                "name": "protected_upload_releases_expires",
                "expireAfterSeconds": 0_i32
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 87: the `upload_sessions` path index. Re-running is a no-op.
///
/// Serves `fetch_upload_session_by_path`: the sweep of unfinished multipart uploads finds the
/// session of an object key by it. Not unique: every path embeds its session id already.
pub async fn create_upload_session_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "upload_sessions",
        "indexes": [
            {
                "key": {
                    "path": 1_i32
                },
                "name": "upload_sessions_path"
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 88: the indexes of phase 4 slice 3, shared by the migration and `init.rs`. Re-running
/// is a no-op.
///
/// `e2ee_day_counters`: each document is one scope's bytes for one UTC day, keyed by
/// `E2eeDayCounter::key` and read and written only by that id. The TTL index removes a day once
/// its `expires_at` (the end of the day plus two days) has passed, which MongoDB only does for a
/// BSON date.
///
/// `e2ee_blobs`: the chunked expiry index serves `fetch_expired_chunked_e2ee_blobs` (the sweep by
/// `expires_at`, then `_id`), the uploader index `sum_unacked_chunked_e2ee_blob_bytes`. Both are
/// partial on `chunked: true`, so one-shot blobs stay out of them.
///
/// `upload_sessions`: the expiry index and the state index over protected-channel sessions serve
/// the two arms of `fetch_reapable_upload_sessions`.
pub async fn create_e2ee_retention_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": E2EE_DAY_COUNTERS_COLLECTION,
        "indexes": [
            {
                "key": {
                    "expires_at": 1_i32
                },
                "name": "e2ee_day_counters_expires",
                "expireAfterSeconds": 0_i32
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "e2ee_blobs",
        "indexes": [
            {
                "key": {
                    "expires_at": 1_i32,
                    "_id": 1_i32
                },
                "name": "e2ee_blobs_chunked_expires_at",
                "partialFilterExpression": {
                    "chunked": true
                }
            },
            {
                "key": {
                    "uploader_user_id": 1_i32
                },
                "name": "e2ee_blobs_chunked_uploader",
                "partialFilterExpression": {
                    "chunked": true
                }
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "upload_sessions",
        "indexes": [
            {
                "key": {
                    "expires_at": 1_i32
                },
                "name": "upload_sessions_expires_at"
            },
            {
                "key": {
                    "state": 1_i32
                },
                "name": "upload_sessions_protected_state",
                "partialFilterExpression": {
                    "kind.ProtectedChannel": {
                        "$exists": true
                    }
                }
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 83: the protected channel egress index, shared by the migration and `init.rs` (same
/// shape as create_protected_blob_indexes). Re-running is a no-op.
///
/// Each `protected_channel_egress` document is one channel's served bytes for one UTC day, keyed
/// `<channel_id>:<yyyymmdd>` and read and written only by that id. The TTL index removes a day
/// once its `expires_at` (the end of the day plus two days) has passed. MongoDB only expires a
/// document whose `expires_at` is a BSON date.
pub async fn create_protected_egress_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "protected_channel_egress",
        "indexes": [
            {
                "key": {
                    "expires_at": 1_i32
                },
                "name": "protected_channel_egress_expires",
                "expireAfterSeconds": 0_i32
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 86: the guest account indexes on `users`, shared by the migration and `init.rs` (same
/// shape as create_protected_egress_indexes). Re-running is a no-op.
///
/// Both are sparse: only a guest account carries the `guest` field, so every other user stays out
/// of them. Neither is unique, and neither expires documents on its own: an expired guest is
/// removed by the purge sweep, which has more to clean up than the user document.
pub async fn create_guest_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "users",
        "indexes": [
            // Serves the purge sweep: guests whose time has run out.
            {
                "key": {
                    "guest.expires_at": 1_i32
                },
                "name": "guest_expires_at",
                "sparse": true
            },
            // Serves the count of guests alive in one server.
            {
                "key": {
                    "guest.server": 1_i32
                },
                "name": "guest_server",
                "sparse": true
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 91: the Protected server indexes, for the migration and `init.rs`. Re-running is a
/// no-op, and an index that is there under another name counts. Every index is tried; the first
/// failure is returned.
pub async fn create_protected_server_indexes(
    db: &crate::mongodb::Database,
) -> crate::mongodb::error::Result<()> {
    let mut missing = missing_protected_server_indexes(db).await.into_iter();
    missing.next().map_or(Ok(()), |(_, error)| Err(error))
}

/// `create_protected_server_indexes` at every start: each index that could not be built is
/// logged and reported, and the start goes on.
async fn keep_protected_server_indexes(db: &crate::mongodb::Database) {
    for (index, error) in missing_protected_server_indexes(db).await {
        let message = format!("PROTECTED_SERVER_INDEX_MISSING index={index}: {error}");
        log::error!("{message}");
        revolt_config::capture_message(&message, revolt_config::Level::Error);
    }
}

/// Build every index of `protected_server_indexes` that is not there. Those that could not be
/// built, as `collection.name`, and why.
async fn missing_protected_server_indexes(
    db: &crate::mongodb::Database,
) -> Vec<(String, crate::mongodb::error::Error)> {
    let mut missing = Vec::new();
    for (collection, indexes) in protected_server_indexes() {
        for index in indexes {
            if let Err(error) = ensure_index(db, collection, &index).await {
                let name = index.get_str("name").unwrap_or_default();
                missing.push((format!("{collection}.{name}"), error));
            }
        }
    }
    missing
}

/// Build one index. MongoDB refuses a second index with the same key and options, whatever its
/// name, and the one that is there does the same work: that is no failure. One with the same key
/// and other options is.
async fn ensure_index(
    db: &crate::mongodb::Database,
    collection: &str,
    index: &Document,
) -> crate::mongodb::error::Result<()> {
    let created = db
        .run_command(doc! { "createIndexes": collection, "indexes": [index.clone()] })
        .await;
    let Err(error) = created else {
        return Ok(());
    };
    // 85 = IndexOptionsConflict, 86 = IndexKeySpecsConflict
    let conflict = matches!(
        *error.kind,
        crate::mongodb::error::ErrorKind::Command(ref command) if [85, 86].contains(&command.code)
    );
    if conflict {
        let stored = db.run_command(doc! { "listIndexes": collection }).await?;
        let same = stored
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .is_ok_and(|stored| {
                stored
                    .iter()
                    .filter_map(Bson::as_document)
                    .any(|stored| is_same_index(stored, index))
            });
        if same {
            return Ok(());
        }
    }
    Err(error)
}

/// Whether two index documents have the same key, in order, and the same options. Their names
/// and what the server adds don't count, and neither does how wide a number is stored.
fn is_same_index(stored: &Document, wanted: &Document) -> bool {
    fn plain(value: &Bson) -> Bson {
        match value {
            Bson::Int32(number) => Bson::Double(f64::from(*number)),
            Bson::Int64(number) => Bson::Double(*number as f64),
            other => other.clone(),
        }
    }
    let key = |index: &Document| -> Option<Vec<(String, Bson)>> {
        Some(
            index
                .get_document("key")
                .ok()?
                .iter()
                .map(|(field, order)| (field.clone(), plain(order)))
                .collect(),
        )
    };
    let not_options = ["v", "key", "name", "ns", "background"];
    let options = |index: &Document| -> HashMap<String, String> {
        index
            .iter()
            .filter(|(field, _)| !not_options.contains(&field.as_str()))
            .map(|(field, value)| (field.clone(), plain(value).to_string()))
            .collect()
    };
    key(stored).is_some() && key(stored) == key(wanted) && options(stored) == options(wanted)
}

/// The indexes of the Protected server collections, by collection.
///
/// `server_protections` and `protected_server_storage` need nothing beyond `_id`: each document is
/// keyed by its server id. The other new collections hold a server's rows, listed and deleted by
/// `server_id`. The TTL indexes are on BSON dates; a seat request goes once it is
/// `SEAT_REQUEST_DAYS` old.
///
/// Six indexes are on collections from before: the channels of a server, a server's
/// entitlements, one person's files in a server, the envelopes of one of a device's two
/// mailboxes, the Protected servers in id order, and the end of the events that count seat
/// requests. The Protected servers' one holds no other server, so listing them a page at a time
/// reads none; the last one holds no other event.
fn protected_server_indexes() -> [(&'static str, Vec<Document>); 10] {
    let ttl = |field: &str, name: &str, seconds: i32| {
        doc! {
            "key": { field: 1_i32 },
            "name": name,
            "expireAfterSeconds": seconds
        }
    };
    let by = |fields: &[&str], name: &str| {
        let key: Document = fields
            .iter()
            .map(|field| (field.to_string(), Bson::Int32(1)))
            .collect();
        doc! { "key": key, "name": name }
    };
    let request_seconds = (crate::SEAT_REQUEST_DAYS * 24 * 60 * 60) as i32;

    [
        (
            "server_slots",
            vec![
                by(&["server_id"], "server_slots_server"),
                by(&["user_id"], "server_slots_user"),
            ],
        ),
        (
            "channel_reservations",
            vec![
                by(&["server_id"], "channel_reservations_server"),
                ttl("expires_at", "channel_reservations_expires", 0),
            ],
        ),
        (
            "server_seat_requests",
            vec![
                by(&["server_id"], "server_seat_requests_server"),
                by(&["user_id"], "server_seat_requests_user"),
                ttl("at", "server_seat_requests_expires", request_seconds),
            ],
        ),
        (
            "protected_server_egress",
            vec![
                by(&["server_id"], "protected_server_egress_server"),
                ttl("expires_at", "protected_server_egress_expires", 0),
            ],
        ),
        (
            "protected_channel_blobs",
            vec![by(
                &["server_id", "uploader_user_id", "state"],
                "protected_channel_blobs_server_uploader_state",
            )],
        ),
        ("channels", vec![by(&["server"], "channels_server")]),
        (
            "channel_entitlements",
            vec![by(&["server_id"], "channel_entitlements_server")],
        ),
        (
            "e2ee_queue",
            vec![by(
                &["recipient_user_id", "recipient_device_id", "scope"],
                "recipient_scope",
            )],
        ),
        (
            "servers",
            vec![doc! {
                "key": { "protected_mode": 1_i32, "_id": 1_i32 },
                "name": "servers_protected",
                "partialFilterExpression": { "protected_mode": true }
            }],
        ),
        (
            "ratelimit_events",
            vec![doc! {
                "key": { "expires_at": 1_i32 },
                "name": "ratelimit_events_expires",
                "expireAfterSeconds": 0_i32,
                "partialFilterExpression": { "expires_at": { "$exists": true } }
            }],
        ),
    ]
}

/// Revision 90: the Sloga TV indexes, shared by the migration and `init.rs` (same shape as
/// create_payment_indexes). Re-running is a no-op.
///
/// The unique indexes of `tv_devices` are partial on `$type: "string"`: a device carries a
/// credential or a session, never both, and any number of rows lack each. The TTL indexes of
/// `tv_requests` and `tv_pairings` are on `ttl_at`, a BSON date, because MongoDB does not expire
/// the integer `expires_at` beside it.
pub async fn create_tv_indexes(db: &crate::mongodb::Database) -> crate::mongodb::error::Result<()> {
    db.run_command(doc! {
        "createIndexes": "tv_servers",
        "indexes": [
            // ENFORCES one server per host name label.
            {
                "key": {
                    "label": 1_i32
                },
                "name": "tv_servers_label_unique",
                "unique": true
            },
            // ENFORCES one server per credential, and serves its lookup.
            {
                "key": {
                    "credential_hash": 1_i32
                },
                "name": "tv_servers_credential_unique",
                "unique": true
            },
            // Serves a user's own servers.
            {
                "key": {
                    "owner_id": 1_i32
                },
                "name": "tv_servers_owner"
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "tv_shares",
        "indexes": [
            // Serves the servers shared with a user.
            {
                "key": {
                    "_id.user": 1_i32
                },
                "name": "tv_shares_user"
            },
            // Serves the shares of a server.
            {
                "key": {
                    "_id.server": 1_i32
                },
                "name": "tv_shares_server"
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "tv_requests",
        "indexes": [
            // Serves the open requests of a server.
            {
                "key": {
                    "server_id": 1_i32
                },
                "name": "tv_requests_server"
            },
            {
                "key": {
                    "ttl_at": 1_i32
                },
                "name": "tv_requests_ttl",
                "expireAfterSeconds": 0_i32
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "tv_pairings",
        "indexes": [
            // ENFORCES one pairing per code, and serves the lookup by code.
            {
                "key": {
                    "code_hash": 1_i32
                },
                "name": "tv_pairings_code_unique",
                "unique": true
            },
            {
                "key": {
                    "ttl_at": 1_i32
                },
                "name": "tv_pairings_ttl",
                "expireAfterSeconds": 0_i32
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "tv_devices",
        "indexes": [
            // Serves a user's devices.
            {
                "key": {
                    "user_id": 1_i32
                },
                "name": "tv_devices_user"
            },
            // ENFORCES one device per credential, and serves its lookup.
            {
                "key": {
                    "credential_hash": 1_i32
                },
                "name": "tv_devices_credential_unique",
                "unique": true,
                "partialFilterExpression": {
                    "credential_hash": { "$type": "string" }
                }
            },
            // ENFORCES one device per session, and serves its lookup.
            {
                "key": {
                    "session_id": 1_i32
                },
                "name": "tv_devices_session_unique",
                "unique": true,
                "partialFilterExpression": {
                    "session_id": { "$type": "string" }
                }
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "tv_certificates",
        "indexes": [
            // Serves the count of certificates first issued since a time.
            {
                "key": {
                    "counted_at": 1_i32
                },
                "name": "tv_certificates_counted"
            }
        ]
    })
    .await?;

    Ok(())
}

/// The seeded `cipher_numbers` table holds numbers 1 through this. Fixed
/// rather than read from `features.payments.cipher_cap`: migrations read no
/// config, and the model's `seed_cipher_numbers(cap)` can extend the table
/// if the cap is ever raised. A lower cap has to be enforced where numbers
/// are claimed, not here.
pub const CIPHER_NUMBER_SEED_CAP: u32 = 1000;

/// Revision 74: the payments + Cipher indexes, shared by the migration and
/// `init.rs`. Re-running is a no-op: createIndexes with an identical name
/// and spec succeeds without change.
///
/// The unique indexes on optional fields are PARTIAL on `$type: "string"`,
/// not plain unique: an absent `checkout_session_id`, `payment_intent_id` or
/// `order_id` is the normal state of most rows, and a plain unique index
/// would index every absent value as null and reject the second such row.
pub async fn create_payment_indexes(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    db.run_command(doc! {
        "createIndexes": "payment_orders",
        "indexes": [
            // ENFORCES one order per Checkout Session, and serves the
            // webhook's lookup by session.
            {
                "key": {
                    "checkout_session_id": 1_i32
                },
                "name": "payment_orders_session_unique",
                "unique": true,
                "partialFilterExpression": {
                    "checkout_session_id": { "$type": "string" }
                }
            },
            // ENFORCES one order per PaymentIntent, and serves the refund
            // and dispute lookups by intent.
            {
                "key": {
                    "payment_intent_id": 1_i32
                },
                "name": "payment_orders_intent_unique",
                "unique": true,
                "partialFilterExpression": {
                    "payment_intent_id": { "$type": "string" }
                }
            },
            // Serves a user's orders (pending checkout, account deletion).
            {
                "key": {
                    "user_id": 1_i32
                },
                "name": "payment_orders_user"
            },
            // Serves the crond sweeps over orders in a state, oldest first.
            {
                "key": {
                    "state": 1_i32,
                    "created_at": 1_i32
                },
                "name": "payment_orders_state_created"
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "cipher_numbers",
        "indexes": [
            // ENFORCES one number per order: a fulfilment retried after a
            // crash finds the number it already claimed instead of taking
            // a second one.
            {
                "key": {
                    "order_id": 1_i32
                },
                "name": "cipher_numbers_order_unique",
                "unique": true,
                "partialFilterExpression": {
                    "order_id": { "$type": "string" }
                }
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "cipher_memberships",
        "indexes": [
            // ENFORCES one member per number.
            {
                "key": {
                    "number": 1_i32
                },
                "name": "cipher_memberships_number_unique",
                "unique": true
            }
        ]
    })
    .await?;

    db.run_command(doc! {
        "createIndexes": "payment_events",
        "indexes": [
            // Serves the crond retry scan over Failed events, oldest first.
            {
                "key": {
                    "state": 1_i32,
                    "received_at": 1_i32
                },
                "name": "payment_events_state_received"
            }
        ]
    })
    .await?;

    Ok(())
}

/// Revision 74: seed `cipher_numbers` with every number from 1 through
/// `CIPHER_NUMBER_SEED_CAP`, unclaimed. Shared by the migration and
/// `init.rs`.
///
/// One unordered `insert_many` of bare `{_id}` rows. Inserts only: an
/// existing row, claimed or not, fails its own insert with a duplicate key
/// and is left exactly as it is, so an `order_id` is never touched, and
/// unordered means every other row is still inserted. A failure made only
/// of duplicate keys is success (`seed_failed_only_on_existing_rows`).
/// Works on every MongoDB version, unlike an upsert with an empty
/// `$setOnInsert`, which needs 5.0 or later.
///
/// `_id` is written as Int64 because that is what bson 2 writes for the
/// model's `number: u32` through serde (`to_document` and the raw
/// serializer `insert_one` uses). `doc!` turns a bare `u32` into Int32
/// instead; equality and range filters match across the two widths, but
/// `$type` filters and whole-document comparisons do not.
pub async fn seed_cipher_numbers_table(
    db: &crate::mongodb::Database,
) -> Result<(), crate::mongodb::error::Error> {
    let rows: Vec<Document> = (1..=CIPHER_NUMBER_SEED_CAP)
        .map(|number| doc! { "_id": i64::from(number) })
        .collect();

    match db
        .collection::<Document>("cipher_numbers")
        .insert_many(rows)
        .ordered(false)
        .await
    {
        Ok(_) => Ok(()),
        Err(error) if seed_failed_only_on_existing_rows(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Whether an unordered `insert_many` failed only on rows that already
/// exist: every write error is a duplicate key (11000) and there is no
/// write concern error. The same rule as `is_only_duplicate_keys` in
/// `models/cipher_numbers/ops/mongodb.rs`.
fn seed_failed_only_on_existing_rows(error: &crate::mongodb::error::Error) -> bool {
    match *error.kind {
        crate::mongodb::error::ErrorKind::InsertMany(ref failure) => {
            failure.write_concern_error.is_none()
                && failure.write_errors.as_ref().is_some_and(|errors| {
                    errors.iter().all(|write_error| write_error.code == 11000)
                })
        }
        _ => false,
    }
}

/// Revision 72 (the A11 backfill): which channel, if any, becomes a server's
/// AFK channel. Pure, so every case is unit-tested without a database.
///
/// Designates only when the server has no `afk_channel_id` yet and EXACTLY one
/// of its channels is all of
/// - a voice channel by the predicate `Server::validate_afk_channel` applies:
///   `Channel::server()` names this server and `Channel::voice()` is `Some`
///   (a `TextChannel` whose `voice` is present and not disabled),
/// - not behind a client gate (age, spoiler or password,
///   `Channel::has_client_gate`), which `Server::validate_afk_channel` also
///   refuses: idle members are moved into the AFK channel without being
///   asked, and some of them have not been let into a gated one, and
/// - named "afk" case-insensitively, exactly as the old client matched it:
///   `channel.name?.toLowerCase() === "afk"` (frontend `96158a82`,
///   `rtc/state.tsx:2982` and `ServerSidebar.tsx:1038`).
///
/// Two or more matches designate nothing: the old client treated them all as
/// AFK, and picking one would be a guess. A gated or disabled channel named
/// "afk" is not a match at all, so it neither gets designated nor makes an
/// eligible one ambiguous. The result never sets `afk_timeout`.
fn afk_backfill_designation(
    server_id: &str,
    already_designated: bool,
    channels: &[crate::Channel],
) -> Option<String> {
    if already_designated {
        return None;
    }

    let mut matches = channels.iter().filter(|channel| {
        channel.server() == Some(server_id)
            && channel.voice().is_some()
            && !channel.has_client_gate()
            && matches!(
                channel,
                crate::Channel::TextChannel { name, .. } if name.to_lowercase() == "afk"
            )
    });

    let only = matches.next()?;
    if matches.next().is_some() {
        return None;
    }

    Some(only.id().to_string())
}

/// `ChannelPermission::ManageServer` as revision 73 reads it. Literal, so a
/// later renumbering cannot change what this migration did; a unit test pins
/// it to the enum as it stands.
const MANAGE_SERVER_BIT: i64 = 1 << 1;

/// `ChannelPermission::ViewAuditLog` as revision 73 grants it, in both stored
/// integer widths (see `view_audit_log_backfill_plan`).
const VIEW_AUDIT_LOG_BIT: i64 = 1 << 14;
const VIEW_AUDIT_LOG_BIT_I32: i32 = 1 << 14;

/// What revision 73 does to one server's `roles` document.
#[derive(Debug, Default, PartialEq)]
struct ViewAuditLogBackfill {
    /// `(role id, operand)` pairs to `$bit or` into
    /// `roles.<id>.permissions.a`. The operand has the stored integer type of
    /// that `a`, so the update keeps the field's type.
    targets: Vec<(String, Bson)>,
    /// Roles whose `a` already carries ViewAuditLog. Nothing to do; counted
    /// for the log.
    already_granted: u64,
    /// `(role id, reason)` for roles whose shape could not be read.
    skipped: Vec<(String, &'static str)>,
}

/// Revision 73 (the ViewAuditLog backfill): which of a server's roles gain
/// ViewAuditLog. Pure, so every case is unit-tested without a database.
///
/// A role is a target when it effectively grants ManageServer and does not
/// yet allow ViewAuditLog: its ALLOW bits (`permissions.a`) include
/// ManageServer and its DENY bits (`permissions.d`) do not.
/// `PermissionValue::apply` revokes deny after allow, so a role that both
/// allows and denies ManageServer does not grant it and is not a target.
///
/// `a` and `d` are read as Int32 or Int64; a missing `d` denies nothing.
/// Any other shape (a role that is not a document, no `permissions`
/// document, `a` missing or of another type, `d` of another type, or a
/// role id that is not a plain key) is skipped with a reason and never
/// panics: a panic here crash-loops delta at boot.
fn view_audit_log_backfill_plan(roles: &Document) -> ViewAuditLogBackfill {
    let mut plan = ViewAuditLogBackfill::default();

    for (role_id, role) in roles {
        // The id becomes part of a dotted update path.
        if role_id.is_empty() || role_id.contains('.') || role_id.starts_with('$') {
            plan.skipped
                .push((role_id.clone(), "the role id is not a plain key"));
            continue;
        }

        let Bson::Document(role) = role else {
            plan.skipped
                .push((role_id.clone(), "the role is not a document"));
            continue;
        };

        let Some(Bson::Document(permissions)) = role.get("permissions") else {
            plan.skipped
                .push((role_id.clone(), "permissions is missing or not a document"));
            continue;
        };

        let (allow, operand) = match permissions.get("a") {
            Some(Bson::Int64(allow)) => (*allow, Bson::Int64(VIEW_AUDIT_LOG_BIT)),
            Some(Bson::Int32(allow)) => (i64::from(*allow), Bson::Int32(VIEW_AUDIT_LOG_BIT_I32)),
            _ => {
                plan.skipped.push((
                    role_id.clone(),
                    "permissions.a is missing or not an Int32 or Int64",
                ));
                continue;
            }
        };

        let deny = match permissions.get("d") {
            None => 0,
            Some(Bson::Int64(deny)) => *deny,
            Some(Bson::Int32(deny)) => i64::from(*deny),
            Some(_) => {
                plan.skipped
                    .push((role_id.clone(), "permissions.d is not an Int32 or Int64"));
                continue;
            }
        };

        if allow & VIEW_AUDIT_LOG_BIT != 0 {
            plan.already_granted += 1;
        } else if allow & MANAGE_SERVER_BIT != 0 && deny & MANAGE_SERVER_BIT == 0 {
            plan.targets.push((role_id.clone(), operand));
        }
    }

    plan
}

#[cfg(test)]
mod afk_backfill_tests {
    use super::*;
    use crate::{Channel, VoiceInformation};

    // Braces in string needles are written as escapes, a habit from when the
    // voice suite's `strip_test_items` brace-matched this module out of its
    // workspace scan on raw text. It reads literal-blanked text now, so a
    // brace in a string no longer moves that match.
    const SOURCE: &str = include_str!("scripts.rs");
    const OPEN: char = '\u{7b}';
    const CLOSE: char = '\u{7d}';

    fn channel(id: &str, server: &str, name: &str, voice: Option<VoiceInformation>) -> Channel {
        Channel::TextChannel {
            id: id.to_string(),
            server: server.to_string(),
            name: name.to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions: None,
            role_permissions: HashMap::new(),
            nsfw: false,
            spoiler: false,
            voice,
            slowmode: None,
            announcement: None,
            protected: false,
            protected_history: None,
            no_text: false,
        }
    }

    fn voice(id: &str, name: &str) -> Channel {
        channel(id, "S", name, Some(VoiceInformation::default()))
    }

    /// Everything above this test module: the shipping source.
    fn shipping() -> &'static str {
        let end = SOURCE
            .find("#[cfg(test)]")
            .expect("the test module attribute");
        &SOURCE[..end]
    }

    /// Text from the brace at `open` through its matching close.
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces from byte {open}");
    }

    /// The `if revision <= 72` block of `run_migrations`.
    fn backfill_block() -> &'static str {
        let needle = format!("if revision <= 72 {OPEN}");
        let at = shipping()
            .find(&needle)
            .expect("the revision 72 migration block");
        braced(shipping(), at + needle.len() - 1)
    }

    /// The body of `afk_backfill_designation`.
    fn designation_fn() -> &'static str {
        let at = shipping()
            .find("fn afk_backfill_designation(")
            .expect("the selection fn");
        let open = at + shipping()[at..].find(OPEN).expect("its body");
        braced(shipping(), open)
    }

    #[test]
    fn upper_case_afk_is_designated() {
        let channels = [voice("A", "AFK"), voice("B", "General")];
        assert_eq!(
            afk_backfill_designation("S", false, &channels).as_deref(),
            Some("A")
        );
    }

    #[test]
    fn lower_case_afk_is_designated() {
        let channels = [voice("B", "General"), voice("A", "afk")];
        assert_eq!(
            afk_backfill_designation("S", false, &channels).as_deref(),
            Some("A")
        );
    }

    #[test]
    fn kelvin_sign_lower_cases_to_afk_as_it_did_in_the_client() {
        // U+212A lower-cases to "k" under both JS `toLowerCase` and Rust
        // `to_lowercase`, so the old client matched this name too.
        let channels = [voice("A", "AF\u{212A}")];
        assert_eq!(
            afk_backfill_designation("S", false, &channels).as_deref(),
            Some("A")
        );
    }

    #[test]
    fn names_that_only_contain_afk_are_not_matched() {
        let channels = [
            voice("A", " afk"),
            voice("B", "afk-room"),
            voice("C", "AFK 2"),
        ];
        assert_eq!(afk_backfill_designation("S", false, &channels), None);
    }

    #[test]
    fn two_matches_designate_nothing() {
        let channels = [voice("A", "afk"), voice("B", "AFK")];
        assert_eq!(afk_backfill_designation("S", false, &channels), None);
    }

    #[test]
    fn a_text_channel_named_afk_is_not_designated() {
        let channels = [channel("A", "S", "afk", None)];
        assert_eq!(afk_backfill_designation("S", false, &channels), None);
    }

    #[test]
    fn a_voice_channel_with_voice_disabled_is_not_designated() {
        let disabled = VoiceInformation {
            max_users: None,
            disabled: true,
            ..Default::default()
        };
        let channels = [channel("A", "S", "afk", Some(disabled))];
        assert_eq!(afk_backfill_designation("S", false, &channels), None);
    }

    #[test]
    fn a_disabled_afk_channel_does_not_make_an_enabled_one_ambiguous() {
        let disabled = VoiceInformation {
            max_users: None,
            disabled: true,
            ..Default::default()
        };
        let channels = [channel("A", "S", "afk", Some(disabled)), voice("B", "AFK")];
        assert_eq!(
            afk_backfill_designation("S", false, &channels).as_deref(),
            Some("B")
        );
    }

    #[test]
    fn another_servers_channel_is_not_designated() {
        let channels = [channel("A", "T", "afk", Some(VoiceInformation::default()))];
        assert_eq!(afk_backfill_designation("S", false, &channels), None);
    }

    #[test]
    fn an_already_designated_server_is_untouched() {
        let channels = [voice("A", "afk")];
        assert_eq!(afk_backfill_designation("S", true, &channels), None);
    }

    /// A voice channel named "afk" behind client gate number `gate`: 0 age,
    /// 1 spoiler, 2 password.
    fn gated(id: &str, name: &str, gate: usize) -> Channel {
        let mut channel = voice(id, name);
        let Channel::TextChannel {
            nsfw,
            spoiler,
            description,
            ..
        } = &mut channel
        else {
            unreachable!("`voice` builds a TextChannel");
        };
        match gate {
            0 => *nsfw = true,
            1 => *spoiler = true,
            _ => {
                *description = Some(
                    [
                        crate::CHANNEL_PASSWORD_PREFIX,
                        "ab",
                        crate::CHANNEL_PASSWORD_SUFFIX,
                    ]
                    .concat(),
                )
            }
        }
        channel
    }

    /// Wave BG: the backfill must not designate a channel that
    /// `Server::validate_afk_channel` would refuse. Each gate on its own
    /// keeps a lone "afk" channel from being designated. Control: the gate
    /// exclusion deleted.
    #[test]
    fn a_gated_afk_channel_is_not_designated() {
        for gate in 0..3 {
            let channels = [gated("A", "afk", gate), voice("B", "General")];
            assert_eq!(
                afk_backfill_designation("S", false, &channels),
                None,
                "gate {gate}"
            );
        }

        // A description that is not a password line is no gate.
        let mut described = voice("A", "afk");
        if let Channel::TextChannel { description, .. } = &mut described {
            *description = Some("Idle here".to_string());
        }
        assert_eq!(
            afk_backfill_designation("S", false, &[described]).as_deref(),
            Some("A")
        );
    }

    /// Follows `a_disabled_afk_channel_does_not_make_an_enabled_one_ambiguous`:
    /// a gated "afk" channel is not a candidate at all, so an ungated one
    /// beside it is still the only match. Control: the gate applied after the
    /// uniqueness decision instead of inside the filter.
    #[test]
    fn a_gated_afk_channel_does_not_make_an_ungated_one_ambiguous() {
        for gate in 0..3 {
            let channels = [gated("A", "afk", gate), voice("B", "AFK")];
            assert_eq!(
                afk_backfill_designation("S", false, &channels).as_deref(),
                Some("B"),
                "gate {gate}"
            );
        }
    }

    /// The one literal pin on `LATEST_REVISION`: bumping the constant without
    /// meaning to fails here. Every other test reads the constant.
    #[test]
    fn latest_revision_is_pinned() {
        assert_eq!(
            LATEST_REVISION, 92,
            "the AFK backfill is revision 72, the ViewAuditLog backfill 73, the payments collections 74, protected channels 75, the Prot collections 76, E2EE removal tombstones 77, protected channels S2 78, the Prot tanks (S5b) 79, protected channels S4 80, the Prot store (S6) 81, passkeys 82, protected channels S3 83, message_expiries 84, e2ee_dm_marks 85, guest accounts 86, phase 4 slice 2 chunked uploads 87, phase 4 slice 3 ack and retention 88, notification prefs 89, Sloga TV 90, Protected servers 91"
        );
    }

    /// Revision 77 (E2EE removal tombstones): exactly one
    /// `if revision <= 77` block, at the top level of `run_migrations` after
    /// the 76 (Prot) block closes (the nesting trap the 72 to 76 pins
    /// describe). It was the last migration when it landed; which block is
    /// last is pinned through `LATEST_REVISION` in `passkeys_migration_tests`.
    #[test]
    fn revision_77_is_one_top_level_block_after_76() {
        let needle_76 = format!("if revision <= 76 {OPEN}");
        let needle_77 = format!("if revision <= 77 {OPEN}");
        assert_eq!(shipping().matches(&needle_77).count(), 1, "exactly one `{needle_77}`");

        let at_76 = shipping().find(&needle_76).expect("the 76 guard");
        let at_77 = shipping().find(&needle_77).expect("the 77 guard");
        let open_76 = at_76 + needle_76.len() - 1;
        let block_76 = braced(shipping(), open_76);
        assert!(
            !block_76.contains("if revision <= 77"),
            "the revision 77 guard must not be nested inside the 76 block"
        );
        assert!(
            at_77 > open_76 + block_76.len(),
            "the revision 77 guard must come after the 76 block closes"
        );

        let depth_at = |at: usize| -> i64 {
            shipping()[..at]
                .chars()
                .map(|ch| match ch {
                    OPEN => 1,
                    CLOSE => -1,
                    _ => 0,
                })
                .sum()
        };
        assert_eq!(
            depth_at(at_77),
            depth_at(at_76),
            "the 77 guard must sit at the same (top) level as the 76 guard"
        );

        let open_77 = at_77 + needle_77.len() - 1;
        assert!(
            braced(shipping(), open_77).contains("e2ee_removed_devices_index()"),
            "revision 77 must build the shared init.rs spec"
        );
    }

    /// The AFK backfill was the last migration when it landed; so were
    /// revision 81 (the Prot store, S6), the passkeys block (82),
    /// protected channels S3 (83), message_expiries (84),
    /// e2ee_dm_marks (85), guest accounts (86), phase 4 slice 2 chunked
    /// uploads (87), phase 4 slice 3 ack and retention (88) and the
    /// notification prefs (89) and Sloga TV (90), and Protected servers
    /// (91) now is. The 72 to 91
    /// guards are pinned to exactly one block each, and the last guard to
    /// `LATEST_REVISION - 1`.
    #[test]
    fn backfill_is_guarded_by_revision_72_and_revision_91_is_the_last_migration() {
        let guards: Vec<i32> = shipping()
            .match_indices("if revision <= ")
            .map(|(at, needle)| {
                let digits: String = shipping()[at + needle.len()..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                digits.parse().expect("a numeric revision guard")
            })
            .collect();
        assert_eq!(
            guards.iter().filter(|guard| **guard == 72).count(),
            1,
            "exactly one `if revision <= 72` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 73).count(),
            1,
            "exactly one `if revision <= 73` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 74).count(),
            1,
            "exactly one `if revision <= 74` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 75).count(),
            1,
            "exactly one `if revision <= 75` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 76).count(),
            1,
            "exactly one `if revision <= 76` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 77).count(),
            1,
            "exactly one `if revision <= 77` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 78).count(),
            1,
            "exactly one `if revision <= 78` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 79).count(),
            1,
            "exactly one `if revision <= 79` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 80).count(),
            1,
            "exactly one `if revision <= 80` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 81).count(),
            1,
            "exactly one `if revision <= 81` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 82).count(),
            1,
            "exactly one `if revision <= 82` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 83).count(),
            1,
            "exactly one `if revision <= 83` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 86).count(),
            1,
            "exactly one `if revision <= 86` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 84).count(),
            1,
            "exactly one `if revision <= 84` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 85).count(),
            1,
            "exactly one `if revision <= 85` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 87).count(),
            1,
            "exactly one `if revision <= 87` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 88).count(),
            1,
            "exactly one `if revision <= 88` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 89).count(),
            1,
            "exactly one `if revision <= 89` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 90).count(),
            1,
            "exactly one `if revision <= 90` block"
        );
        assert_eq!(
            guards.iter().filter(|guard| **guard == 91).count(),
            1,
            "exactly one `if revision <= 91` block"
        );
        assert_eq!(
            guards.iter().max(),
            Some(&(LATEST_REVISION - 1)),
            "LATEST_REVISION MUST BE +1 to the last migration"
        );
        assert!(
            backfill_block().contains("afk_backfill_designation("),
            "the migration must select through the tested pure fn"
        );
    }

    /// The renumber's nesting trap (M1 audit M1A-1): the revision-72 guard is
    /// a TOP-LEVEL statement of `run_migrations`, a sibling of the 70 and 71
    /// blocks, never inside one of them. Nested inside the 71 block, a
    /// database already at 72 would skip the backfill forever, and every
    /// other pin in this module would still pass. The revision-73, 74, 75, 76,
    /// 78 and 79 guards carry the same trap one to six blocks later, so each
    /// is pinned the same way against the block before it (S2's 78 against
    /// add-device's 77, and against the 76 block as before; the Prot tanks'
    /// 79 against S2's 78; the 77 guard itself is pinned by
    /// `revision_77_is_one_top_level_block_after_76`).
    #[test]
    fn revision_72_to_79_guards_are_top_level_siblings_of_the_previous_block() {
        let depth_at = |at: usize| -> i64 {
            shipping()[..at]
                .chars()
                .map(|ch| match ch {
                    OPEN => 1,
                    CLOSE => -1,
                    _ => 0,
                })
                .sum()
        };
        let guard = |revision: i32| -> usize {
            let needle = format!("if revision <= {revision} {OPEN}");
            assert_eq!(
                shipping().matches(&needle).count(),
                1,
                "exactly one `{needle}`"
            );
            shipping().find(&needle).expect("the guard")
        };
        let (at_70, at_71, at_72, at_73, at_74, at_75, at_76, at_77, at_78, at_79) = (
            guard(70),
            guard(71),
            guard(72),
            guard(73),
            guard(74),
            guard(75),
            guard(76),
            guard(77),
            guard(78),
            guard(79),
        );

        let open_71 = at_71 + format!("if revision <= 71 {OPEN}").len() - 1;
        let block_71 = braced(shipping(), open_71);
        assert!(
            !block_71.contains("if revision <= 72"),
            "the revision 72 guard must not be nested inside the 71 block"
        );
        assert!(
            at_72 > open_71 + block_71.len(),
            "the revision 72 guard must come after the 71 block closes"
        );

        let open_72 = at_72 + format!("if revision <= 72 {OPEN}").len() - 1;
        let block_72 = braced(shipping(), open_72);
        assert!(
            !block_72.contains("if revision <= 73"),
            "the revision 73 guard must not be nested inside the 72 block"
        );
        assert!(
            at_73 > open_72 + block_72.len(),
            "the revision 73 guard must come after the 72 block closes"
        );

        let open_73 = at_73 + format!("if revision <= 73 {OPEN}").len() - 1;
        let block_73 = braced(shipping(), open_73);
        assert!(
            !block_73.contains("if revision <= 74"),
            "the revision 74 guard must not be nested inside the 73 block"
        );
        assert!(
            at_74 > open_73 + block_73.len(),
            "the revision 74 guard must come after the 73 block closes"
        );

        // The same trap one revision on: nested inside the 74 block, the
        // protected-channels migration would never run on a database already
        // at 75.
        let open_74 = at_74 + format!("if revision <= 74 {OPEN}").len() - 1;
        let block_74 = braced(shipping(), open_74);
        assert!(
            !block_74.contains("if revision <= 75"),
            "the revision 75 guard must not be nested inside the 74 block"
        );
        assert!(
            at_75 > open_74 + block_74.len(),
            "the revision 75 guard must come after the 74 block closes"
        );

        // On the Prot ledger: nested inside the 75 block, the Prot
        // collections would never be created on a database already at 76
        // (S1 shipped). `prot_migration_tests` pins the same pair.
        let open_75 = at_75 + format!("if revision <= 75 {OPEN}").len() - 1;
        let block_75 = braced(shipping(), open_75);
        assert!(
            !block_75.contains("if revision <= 76"),
            "the revision 76 guard must not be nested inside the 75 block"
        );
        assert!(
            at_76 > open_75 + block_75.len(),
            "the revision 76 guard must come after the 75 block closes"
        );
        assert!(
            !block_75.contains("if revision <= 78"),
            "the revision 78 guard must not be nested inside the 75 block"
        );

        // And on S2: nested inside the 76 block, the S2 indexes would never
        // be built on a database already at 77 (the Prot ledger shipped) or
        // 78 (add-device migrated first).
        let open_76 = at_76 + format!("if revision <= 76 {OPEN}").len() - 1;
        let block_76 = braced(shipping(), open_76);
        assert!(
            !block_76.contains("if revision <= 78"),
            "the revision 78 guard must not be nested inside the 76 block"
        );
        assert!(
            at_78 > open_76 + block_76.len(),
            "the revision 78 guard must come after the 76 block closes"
        );

        // And after add-device: nested inside the 77 block, the S2 indexes
        // would never be built on a database already at 78.
        let open_77 = at_77 + format!("if revision <= 77 {OPEN}").len() - 1;
        let block_77 = braced(shipping(), open_77);
        assert!(
            !block_77.contains("if revision <= 78"),
            "the revision 78 guard must not be nested inside the 77 block"
        );
        assert!(
            at_78 > open_77 + block_77.len(),
            "the revision 78 guard must come after the 77 block closes"
        );

        // And on the Prot tanks: nested inside the 78 block, the tank
        // collections would never be created on a database already at 79
        // (S2 shipped). `prot_migration_tests` pins 79 against the 76 block.
        let open_78 = at_78 + format!("if revision <= 78 {OPEN}").len() - 1;
        let block_78 = braced(shipping(), open_78);
        assert!(
            !block_78.contains("if revision <= 79"),
            "the revision 79 guard must not be nested inside the 78 block"
        );
        assert!(
            at_79 > open_78 + block_78.len(),
            "the revision 79 guard must come after the 78 block closes"
        );

        let body = shipping()
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + shipping()[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (
                depth_at(at_70),
                depth_at(at_71),
                depth_at(at_72),
                depth_at(at_73),
                depth_at(at_74),
                depth_at(at_75),
                depth_at(at_76),
                depth_at(at_77),
                depth_at(at_78),
                depth_at(at_79)
            ),
            (
                top_level, top_level, top_level, top_level, top_level, top_level, top_level,
                top_level, top_level, top_level
            ),
            "the 70 to 79 guards must all sit at the top level of run_migrations"
        );
    }

    /// The same nesting trap on S4: nested inside S5b's 79 block, the S4
    /// collections and index would never be built on a database already at
    /// 80 (S5b migrated first). Pinned against the 79 block, the one before
    /// it in the chain.
    #[test]
    fn revision_80_guard_is_a_top_level_sibling_after_the_79_block() {
        let depth_at = |at: usize| -> i64 {
            shipping()[..at]
                .chars()
                .map(|ch| match ch {
                    OPEN => 1,
                    CLOSE => -1,
                    _ => 0,
                })
                .sum()
        };
        let guard = |revision: i32| -> usize {
            let needle = format!("if revision <= {revision} {OPEN}");
            assert_eq!(
                shipping().matches(&needle).count(),
                1,
                "exactly one `{needle}`"
            );
            shipping().find(&needle).expect("the guard")
        };
        let (at_79, at_80) = (guard(79), guard(80));

        let open_79 = at_79 + format!("if revision <= 79 {OPEN}").len() - 1;
        let block_79 = braced(shipping(), open_79);
        assert!(
            !block_79.contains("if revision <= 80"),
            "the revision 80 guard must not be nested inside the 79 block"
        );
        assert!(
            at_80 > open_79 + block_79.len(),
            "the revision 80 guard must come after the 79 block closes"
        );

        let body = shipping()
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + shipping()[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (depth_at(at_79), depth_at(at_80)),
            (top_level, top_level),
            "the 79 and 80 guards must both sit at the top level of run_migrations"
        );
    }

    /// The `if revision <= 75` block of `run_migrations`.
    fn protected_channels_block() -> &'static str {
        let needle = format!("if revision <= 75 {OPEN}");
        let at = shipping()
            .find(&needle)
            .expect("the revision 75 migration block");
        braced(shipping(), at + needle.len() - 1)
    }

    /// docs/protected-channels-design.md 2.7: backfill, then create the new
    /// index, then drop the old one, so open groups are never without a
    /// uniqueness guarantee. Control: the drop moved above the create.
    #[test]
    fn revision_75_backfills_then_creates_then_drops() {
        let block: String = protected_channels_block()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        let position = |needle: &str| -> usize {
            assert_eq!(block.matches(needle).count(), 1, "exactly one `{needle}`");
            block.find(needle).expect("the step")
        };

        let backfill = position("db.col::<Document>(\"mls_groups\").update_many(");
        let backfill_spec = format!(
            "db.col::<Document>(\"mls_groups\").update_many(\
             doc!{OPEN}\"kind\":{OPEN}\"$exists\":false{CLOSE}{CLOSE},\
             doc!{OPEN}\"$set\":{OPEN}\"kind\":\"Call\"{CLOSE}{CLOSE}"
        );
        assert!(
            block[backfill..].starts_with(&backfill_spec),
            "the backfill sets kind \"Call\" only where kind is missing"
        );

        let create = position("\"name\":\"open_channel_kind_group\"");
        let create_spec = format!(
            "\"key\":{OPEN}\"channel_id\":1_i32,\"kind\":1_i32{CLOSE},\
             \"name\":\"open_channel_kind_group\",\"unique\":true,\
             \"partialFilterExpression\":{OPEN}\"open\":true{CLOSE}"
        );
        assert!(
            block.contains(&create_spec),
            "the unique (channel_id, kind) index over open groups"
        );

        let drop = position("\"dropIndexes\":\"mls_groups\",\"index\":\"open_channel_group\"");
        let collections = position("create_collection(\"channel_entitlements\")");

        assert!(
            backfill < create,
            "the backfill must run before the index is created"
        );
        assert!(
            create < drop,
            "the new index must exist before the old one is dropped"
        );
        assert!(drop < collections, "the mls_groups steps run first");
    }

    /// The `if revision <= 78` block of `run_migrations`.
    fn protected_s2_block() -> &'static str {
        let needle = format!("if revision <= 78 {OPEN}");
        let at = shipping()
            .find(&needle)
            .expect("the revision 78 migration block");
        braced(shipping(), at + needle.len() - 1)
    }

    /// docs/protected-channels-design.md 2.7 "S2 migration block": the
    /// block creates exactly the two S2 indexes, each on its own collection,
    /// from the specs init.rs uses (the test database is not migrated), and
    /// touches no data. The specs themselves are pinned against MongoDB by
    /// `init_creates_the_s2_indexes` and
    /// `revision_77_creates_the_s2_indexes_and_is_rerunnable`.
    #[test]
    fn revision_77_and_init_build_the_s2_indexes_from_the_shared_specs() {
        let block: String = protected_s2_block()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        for step in [
            "\"createIndexes\":\"channel_seats\",\"indexes\":[super::init::active_seats_index()]",
            "\"createIndexes\":\"mls_commits\",\"indexes\":[super::init::text_welcome_index()]",
        ] {
            assert_eq!(block.matches(step).count(), 1, "exactly one `{step}`");
        }
        assert_eq!(block.matches("\"createIndexes\"").count(), 2, "two steps");
        for needle in ["update_", "delete_", "insert_", "drop", ".ok()", "$set"] {
            assert!(
                !block.contains(needle),
                "the S2 block builds indexes only, and panics on failure; found {needle}"
            );
        }

        const INIT: &str = include_str!("init.rs");
        let init = &INIT[..INIT.find("#[cfg(test)]").unwrap_or(INIT.len())];
        for needle in ["active_seats_index(),", "text_welcome_index(),"] {
            assert_eq!(
                init.matches(needle).count(),
                1,
                "init.rs must build `{needle}` exactly once"
            );
        }
    }

    /// The `if revision <= 80` block of `run_migrations`.
    fn protected_s4_block() -> &'static str {
        let needle = format!("if revision <= 80 {OPEN}");
        let at = shipping()
            .find(&needle)
            .expect("the revision 80 migration block");
        braced(shipping(), at + needle.len() - 1)
    }

    /// docs/protected-channels-design.md 2.7 "S4 migration block": the
    /// block creates the three S4 collections, tolerating only an
    /// already-existing one, and the one S4 index from the spec init.rs
    /// uses (the test database is not migrated), and touches no data. The
    /// spec itself is pinned against MongoDB by
    /// `init_creates_the_s4_collections_and_index` and
    /// `revision_80_creates_the_s4_collections_and_index_and_is_rerunnable`.
    #[test]
    fn revision_80_and_init_build_the_s4_schema_from_the_shared_spec() {
        let block: String = protected_s4_block()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        let step =
            "\"createIndexes\":\"mls_history_links\",\"indexes\":[super::init::history_links_index()]";
        assert_eq!(block.matches(step).count(), 1, "exactly one `{step}`");
        assert_eq!(
            block.matches("\"createIndexes\"").count(),
            1,
            "one index step"
        );
        assert!(
            block.contains(
                "forcollectionin[\"mls_history_links\",\"server_legal_holds\",\"history_wipe_leases\",]"
            ),
            "the block creates the three S4 collections"
        );
        assert!(
            block.contains("command.code==48"),
            "only NamespaceExists (48) may be tolerated"
        );
        assert!(
            block.contains("if!exists{panic!("),
            "any other create failure must panic"
        );
        for needle in ["update_", "delete_", "insert_", "drop", ".ok()", "$set"] {
            assert!(
                !block.contains(needle),
                "the S4 block builds schema only, and panics on failure; found {needle}"
            );
        }

        const INIT: &str = include_str!("init.rs");
        let init = &INIT[..INIT.find("#[cfg(test)]").unwrap_or(INIT.len())];
        for needle in [
            "history_links_index(),",
            "create_collection(\"mls_history_links\")",
            "create_collection(\"server_legal_holds\")",
            "create_collection(\"history_wipe_leases\")",
        ] {
            assert_eq!(
                init.matches(needle).count(),
                1,
                "init.rs must carry `{needle}` exactly once"
            );
        }
    }

    /// A re-run of revision 75 (a panic later in the block leaves the
    /// revision unadvanced) must not fail on the already-dropped index, and
    /// must not swallow any other drop failure.
    #[test]
    fn revision_75_drop_tolerates_only_index_not_found() {
        let block: String = protected_channels_block()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        assert!(
            block.contains("ifcommand.code==27"),
            "only IndexNotFound (27) may be tolerated"
        );
        assert!(
            block.contains("if!already_dropped{panic!("),
            "any other drop failure must panic"
        );
    }

    #[test]
    fn backfill_update_never_overwrites_a_designation() {
        let block: String = backfill_block()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        assert_eq!(block.matches(".update_one(").count(), 1, "one write");
        let at = block.find(".update_one(").expect("the write");
        let open = at + block[at..].find(OPEN).expect("the update filter");
        let filter = braced(&block, open);
        let guard = format!("\"afk_channel_id\":{OPEN}\"$exists\":false{CLOSE}");
        assert!(
            filter.contains(&guard),
            "the update filter must require afk_channel_id not to exist: {filter}"
        );
        let update = &block[open + filter.len()..];
        let set = format!("\"$set\":{OPEN}\"afk_channel_id\":");
        assert!(update.contains(&set), "$set on afk_channel_id: {update}");
    }

    #[test]
    fn backfill_never_mentions_the_timeout() {
        assert!(
            !backfill_block().contains("afk_timeout"),
            "the backfill must never set afk_timeout"
        );
        assert!(
            !designation_fn().contains("afk_timeout"),
            "the selection must never read or set afk_timeout"
        );
    }

    #[test]
    fn backfill_never_deletes() {
        for needle in [
            "$unset",
            "delete_",
            "drop",
            "$pull",
            "update_many",
            "replace_one",
        ] {
            assert!(
                !backfill_block().contains(needle),
                "the backfill must only $set one field; found {needle}"
            );
        }
    }
}

#[cfg(test)]
mod view_audit_log_backfill_tests {
    use super::*;
    use crate::mongodb::bson::{doc, Bson, Document};

    const SOURCE: &str = include_str!("scripts.rs");
    const OPEN: char = '\u{7b}';
    const CLOSE: char = '\u{7d}';

    /// Everything above the first test module: the shipping source.
    fn shipping() -> &'static str {
        let end = SOURCE
            .find("#[cfg(test)]")
            .expect("the test module attribute");
        &SOURCE[..end]
    }

    /// The revision 73 block of `run_migrations`, brace to brace.
    fn backfill_block() -> &'static str {
        let needle = format!("if revision <= 73 {OPEN}");
        let at = shipping()
            .find(&needle)
            .expect("the revision 73 migration block");
        let open = at + needle.len() - 1;
        let mut depth = 0i64;
        for (i, ch) in shipping()[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &shipping()[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces in the revision 73 block");
    }

    fn role(a: Bson) -> Bson {
        Bson::Document(doc! {
            "_id": "R",
            "name": "Role",
            "permissions": { "a": a, "d": 0_i64 },
            "rank": 0_i64
        })
    }

    fn target_ids(plan: &ViewAuditLogBackfill) -> Vec<&str> {
        plan.targets.iter().map(|(id, _)| id.as_str()).collect()
    }

    #[test]
    fn the_literal_bits_match_the_permission_enum() {
        assert_eq!(MANAGE_SERVER_BIT, ChannelPermission::ManageServer as i64);
        assert_eq!(VIEW_AUDIT_LOG_BIT, ChannelPermission::ViewAuditLog as i64);
        assert_eq!(i64::from(VIEW_AUDIT_LOG_BIT_I32), VIEW_AUDIT_LOG_BIT);
    }

    #[test]
    fn int64_manage_server_is_a_target_with_an_int64_operand() {
        let roles = doc! { "A": role(Bson::Int64(MANAGE_SERVER_BIT | 1)) };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(
            plan.targets,
            vec![("A".to_string(), Bson::Int64(VIEW_AUDIT_LOG_BIT))]
        );
        assert_eq!(plan.already_granted, 0);
        assert!(plan.skipped.is_empty());
    }

    #[test]
    fn int32_manage_server_is_a_target_with_an_int32_operand() {
        let roles = doc! { "A": role(Bson::Int32(2 | 4)) };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(
            plan.targets,
            vec![("A".to_string(), Bson::Int32(VIEW_AUDIT_LOG_BIT_I32))]
        );
        assert!(plan.skipped.is_empty());
    }

    #[test]
    fn a_role_without_manage_server_is_not_a_target() {
        let roles = doc! {
            "A": role(Bson::Int64(1 | 4 | (1 << 20))),
            "B": role(Bson::Int32(0)),
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(plan, ViewAuditLogBackfill::default());
    }

    #[test]
    fn a_role_that_already_has_view_audit_log_is_counted_not_targeted() {
        let roles = doc! {
            "A": role(Bson::Int64(MANAGE_SERVER_BIT | VIEW_AUDIT_LOG_BIT)),
            "B": role(Bson::Int32(VIEW_AUDIT_LOG_BIT_I32)),
            "C": role(Bson::Int64(-1)),
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert!(plan.targets.is_empty(), "{plan:?}");
        assert_eq!(plan.already_granted, 3);
        assert!(plan.skipped.is_empty());
    }

    #[test]
    fn malformed_roles_are_skipped_and_the_rest_still_selected() {
        let roles = doc! {
            "string_a": role(Bson::String("2".to_string())),
            "double_a": role(Bson::Double(2.0)),
            "null_a": role(Bson::Null),
            "no_a": { "name": "x", "permissions": { "d": 0_i64 } },
            "no_permissions": { "name": "x" },
            "permissions_not_a_document": { "name": "x", "permissions": 2_i64 },
            "not_a_document": "oops",
            "a.b": role(Bson::Int64(MANAGE_SERVER_BIT)),
            "$x": role(Bson::Int64(MANAGE_SERVER_BIT)),
            "": role(Bson::Int64(MANAGE_SERVER_BIT)),
            "good": role(Bson::Int64(MANAGE_SERVER_BIT)),
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(target_ids(&plan), vec!["good"]);
        assert_eq!(plan.already_granted, 0);
        let mut skipped: Vec<&str> = plan.skipped.iter().map(|(id, _)| id.as_str()).collect();
        skipped.sort_unstable();
        assert_eq!(
            skipped,
            vec![
                "",
                "$x",
                "a.b",
                "double_a",
                "no_a",
                "no_permissions",
                "not_a_document",
                "null_a",
                "permissions_not_a_document",
                "string_a",
            ]
        );
    }

    fn role_with_deny(a: Bson, d: Bson) -> Bson {
        Bson::Document(doc! {
            "_id": "R",
            "name": "Role",
            "permissions": { "a": a, "d": d },
            "rank": 0_i64
        })
    }

    #[test]
    fn allowing_and_denying_manage_server_is_not_a_target() {
        let roles = doc! {
            "A": role_with_deny(Bson::Int64(MANAGE_SERVER_BIT), Bson::Int64(MANAGE_SERVER_BIT)),
            "B": role_with_deny(Bson::Int32(2 | 4), Bson::Int32(2)),
            "C": role_with_deny(Bson::Int64(MANAGE_SERVER_BIT), Bson::Int32(2 | 8)),
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(plan, ViewAuditLogBackfill::default());
    }

    #[test]
    fn denying_manage_server_alone_is_not_a_target() {
        let roles = doc! {
            "A": role_with_deny(Bson::Int64(1), Bson::Int64(MANAGE_SERVER_BIT)),
            "B": role_with_deny(Bson::Int32(0), Bson::Int32(2)),
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(plan, ViewAuditLogBackfill::default());
    }

    #[test]
    fn a_deny_of_other_bits_or_no_deny_still_targets() {
        let roles = doc! {
            "other_bits": role_with_deny(Bson::Int64(MANAGE_SERVER_BIT), Bson::Int64(1 | 4)),
            "int32_zero": role_with_deny(Bson::Int64(MANAGE_SERVER_BIT), Bson::Int32(0)),
            "no_d": { "name": "x", "permissions": { "a": MANAGE_SERVER_BIT } },
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(target_ids(&plan), vec!["other_bits", "int32_zero", "no_d"]);
        assert!(plan.skipped.is_empty());
    }

    #[test]
    fn a_malformed_deny_is_skipped() {
        let roles = doc! {
            "string_d": role_with_deny(Bson::Int64(MANAGE_SERVER_BIT), Bson::String("0".to_string())),
            "double_d": role_with_deny(Bson::Int64(MANAGE_SERVER_BIT), Bson::Double(0.0)),
            "null_d": role_with_deny(Bson::Int64(MANAGE_SERVER_BIT), Bson::Null),
            "good": role(Bson::Int64(MANAGE_SERVER_BIT)),
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(target_ids(&plan), vec!["good"]);
        let skipped: Vec<&str> = plan.skipped.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(skipped, vec!["string_d", "double_d", "null_d"]);
    }

    #[test]
    fn an_empty_roles_document_plans_nothing() {
        assert_eq!(
            view_audit_log_backfill_plan(&Document::new()),
            ViewAuditLogBackfill::default()
        );
    }

    #[test]
    fn several_targets_in_one_server_are_all_selected() {
        let roles = doc! {
            "A": role(Bson::Int64(MANAGE_SERVER_BIT)),
            "B": role(Bson::Int64(1)),
            "C": role(Bson::Int32(2)),
        };
        let plan = view_audit_log_backfill_plan(&roles);
        assert_eq!(
            plan.targets,
            vec![
                ("A".to_string(), Bson::Int64(VIEW_AUDIT_LOG_BIT)),
                ("C".to_string(), Bson::Int32(VIEW_AUDIT_LOG_BIT_I32)),
            ]
        );
    }

    /// Audit M6: delta unwraps the migration at boot, so a panic in this
    /// block crash-loops it.
    #[test]
    fn the_backfill_never_panics() {
        for needle in [".expect(", ".unwrap(", "panic!", "unreachable!", "todo!"] {
            assert!(
                !backfill_block().contains(needle),
                "the revision 73 block must not panic; found {needle}"
            );
        }
    }

    #[test]
    fn the_backfill_selects_through_the_pure_fn_and_only_ors_bits() {
        let block = backfill_block();
        assert!(block.contains("view_audit_log_backfill_plan("));
        assert!(block.contains("\"$bit\""));
        for needle in [
            "$set",
            "$unset",
            "delete_",
            "drop",
            "$pull",
            "update_many",
            "replace_one",
        ] {
            assert!(
                !block.contains(needle),
                "the backfill must only OR bits in; found {needle}"
            );
        }
    }

    /// The update filter re-checks each target at write time: ManageServer
    /// still allowed (which also means `a` exists, so `$bit` never creates a
    /// stub role for one deleted since the read) and not denied.
    #[test]
    fn the_update_rechecks_every_target_at_write_time() {
        let block: String = backfill_block()
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        assert_eq!(
            block.matches(".update_one(").count(),
            1,
            "one write per server"
        );
        assert!(
            block.contains(&format!(
                "filter.insert(allow.clone(),doc!{OPEN}\"$bitsAllSet\":MANAGE_SERVER_BIT{CLOSE}"
            )),
            "the filter must require ManageServer to still be allowed"
        );
        assert!(
            block.contains(&format!(
                "filter.insert(deny,doc!{OPEN}\"$not\":{OPEN}\"$bitsAnySet\":MANAGE_SERVER_BIT{CLOSE}{CLOSE}"
            )),
            "the filter must require ManageServer not to be denied"
        );
        assert!(
            !block.contains(&format!("doc!{OPEN}\"$exists\":true{CLOSE}")),
            "the bit conditions replace the bare existence guard"
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        mongodb::bson::{doc, Bson, Document},
        Database,
    };
    use revolt_permissions::ChannelPermission;

    /// Revision 70 must add UseSoundboard to servers made before the
    /// soundboard existed, and leave every later server exactly as it is:
    /// one of those lacking the bit had it removed by its owner.
    #[tokio::test]
    async fn revision_70_backfills_soundboard_only_on_pre_soundboard_servers() {
        // What `database_test!` does, by hand: the macro names the database
        // after this file's path and line, which from this deep a path comes
        // to 73 characters, past MongoDB's 63-character limit.
        let db = crate::DatabaseInfo::Test("migration_rev70_soundboard".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone()
            else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            let bit = ChannelPermission::UseSoundboard as i64;
            let servers = mongo.col::<Document>("servers");
            servers
                .insert_many(vec![
                    // before the 2026-07-15 cutoff (01KXHH5F00), lacking it
                    doc! { "_id": "01KX0000000000000000000000", "default_permissions": 1_i64 },
                    // before the cutoff, already has it
                    doc! { "_id": "01KX0000000000000000000001", "default_permissions": bit | 2 },
                    // after the cutoff, lacking it on purpose
                    doc! { "_id": "01KZ0000000000000000000000", "default_permissions": 1_i64 },
                ])
                .await
                .expect("insert servers");

            super::run_migrations(&mongo, 70).await;

            let permissions = |id: &'static str| {
                let servers = servers.clone();
                async move {
                    servers
                        .find_one(doc! { "_id": id })
                        .await
                        .expect("find")
                        .expect("server")
                        .get_i64("default_permissions")
                        .expect("i64")
                }
            };

            assert_eq!(permissions("01KX0000000000000000000000").await, 1 | bit);
            assert_eq!(permissions("01KX0000000000000000000001").await, bit | 2);
            assert_eq!(
                permissions("01KZ0000000000000000000000").await,
                1,
                "a server created after the soundboard shipped must be left alone"
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 73 must OR ViewAuditLog into exactly the roles that allow
    /// ManageServer without denying it, keep the stored integer width of each `a`,
    /// skip malformed roles and servers without panicking, leave everything
    /// else byte-for-byte alone, and be a no-op when re-run.
    #[tokio::test]
    async fn revision_73_backfills_view_audit_log_onto_manage_server_roles() {
        // Named by hand for the same 63-character reason as revision 70's.
        let db = crate::DatabaseInfo::Test("migration_rev73_view_audit_log".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            const MANAGE: i64 = ChannelPermission::ManageServer as i64;
            const VIEW: i64 = ChannelPermission::ViewAuditLog as i64;

            let role = |a: Bson| {
                doc! {
                    "name": "Role",
                    "permissions": { "a": a, "d": 0_i64 },
                    "rank": 0_i64
                }
            };

            let seeded = vec![
                // Int64 `a` (what serde writes): one ManageServer role, one
                // without, one that already has the bit.
                doc! {
                    "_id": "S_INT64",
                    "default_permissions": 1_i64,
                    "roles": {
                        "admin": role(Bson::Int64(MANAGE | 1)),
                        "member": role(Bson::Int64(1)),
                        "auditor": role(Bson::Int64(MANAGE | VIEW | 8)),
                        // Allows and denies ManageServer: not effective.
                        "denied": {
                            "name": "Role",
                            "permissions": { "a": MANAGE | 1, "d": MANAGE },
                            "rank": 0_i64
                        },
                        // No `d` at all: denies nothing.
                        "no_deny": { "name": "Role", "permissions": { "a": MANAGE } },
                    }
                },
                // Int32 `a` (a hand-edited or legacy document).
                doc! {
                    "_id": "S_INT32",
                    "default_permissions": 1_i64,
                    "roles": {
                        "admin": role(Bson::Int32(2 | 4)),
                        "member": role(Bson::Int32(4)),
                    }
                },
                // No roles field at all (omitted when empty).
                doc! { "_id": "S_NO_ROLES", "default_permissions": VIEW | 1 },
                // Malformed roles beside a well-formed one.
                doc! {
                    "_id": "S_MALFORMED",
                    "default_permissions": 1_i64,
                    "roles": {
                        "string_a": role(Bson::String("2".to_string())),
                        "double_a": role(Bson::Double(2.0)),
                        "no_permissions": { "name": "x" },
                        "not_a_document": "oops",
                        "good": role(Bson::Int64(MANAGE)),
                    }
                },
                // `roles` present but not a document.
                doc! { "_id": "S_ROLES_NULL", "default_permissions": 1_i64, "roles": Bson::Null },
                // Empty roles document.
                doc! { "_id": "S_ROLES_EMPTY", "default_permissions": 1_i64, "roles": {} },
            ];

            let servers = mongo.col::<Document>("servers");
            servers
                .insert_many(seeded.clone())
                .await
                .expect("insert servers");

            // Revisions 74 to 78 and 80 run after it (they touch no server);
            // the return is LATEST_REVISION.
            assert_eq!(
                super::run_migrations(&mongo, 73).await,
                super::LATEST_REVISION
            );

            let fetch = |id: String| {
                let servers = servers.clone();
                async move {
                    servers
                        .find_one(doc! { "_id": id })
                        .await
                        .expect("find")
                        .expect("server")
                }
            };

            let mut expected = seeded.clone();
            // S_INT64.admin gains the bit as Int64.
            expected[0]
                .get_document_mut("roles")
                .expect("roles")
                .insert("admin", role(Bson::Int64(MANAGE | 1 | VIEW)));
            // S_INT64.no_deny gains it too; S_INT64.denied is untouched.
            expected[0]
                .get_document_mut("roles")
                .expect("roles")
                .insert(
                    "no_deny",
                    doc! { "name": "Role", "permissions": { "a": MANAGE | VIEW } },
                );
            // S_INT32.admin gains the bit and stays Int32.
            expected[1]
                .get_document_mut("roles")
                .expect("roles")
                .insert("admin", role(Bson::Int32(2 | 4 | VIEW as i32)));
            // S_MALFORMED.good gains it; the malformed roles are untouched.
            expected[3]
                .get_document_mut("roles")
                .expect("roles")
                .insert("good", role(Bson::Int64(MANAGE | VIEW)));

            for want in &expected {
                let id = want.get_str("_id").expect("_id");
                let got = fetch(id.to_string()).await;
                assert_eq!(&got, want, "server {id} after revision 73");
            }

            // The stored width of the Int32 role is kept, not widened.
            let int32 = fetch("S_INT32".to_string()).await;
            assert_eq!(
                int32
                    .get_document("roles")
                    .and_then(|roles| roles.get_document("admin"))
                    .and_then(|admin| admin.get_document("permissions"))
                    .and_then(|permissions| permissions.get_i32("a"))
                    .expect("an Int32 a"),
                2 | 4 | VIEW as i32
            );

            // Re-running is a no-op.
            assert_eq!(
                super::run_migrations(&mongo, 73).await,
                super::LATEST_REVISION
            );
            for want in &expected {
                let id = want.get_str("_id").expect("_id");
                assert_eq!(
                    &fetch(id.to_string()).await,
                    want,
                    "server {id} after a re-run"
                );
            }

            let mut names = mongo
                .col::<Document>("server_audit_log")
                .list_index_names()
                .await
                .expect("list server_audit_log indexes");
            names.sort_unstable();
            assert_eq!(
                names,
                vec![
                    "_id_",
                    "server_action_id_desc",
                    "server_actor_id_desc",
                    "server_id_desc"
                ]
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 74 must create the payments indexes, with the unique ones
    /// on optional fields PARTIAL (most rows lack the field), seed
    /// cipher_numbers 1..=1000 as Int64, keep an order_id already set, and
    /// be a no-op when re-run. Control: drop a `partialFilterExpression`
    /// and the second session-less order is refused.
    #[tokio::test]
    async fn revision_74_creates_payment_indexes_and_seeds_cipher_numbers() {
        // Named by hand for the same 63-character reason as revision 70's.
        let db = crate::DatabaseInfo::Test("migration_rev74_payments".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // Upstream's revision 74: revision 73 ran, so `server_audit_log`
            // exists (without it, the dev-database trap check refuses).
            mongo
                .db()
                .create_collection("server_audit_log")
                .await
                .expect("create server_audit_log");

            // A number claimed before a crash mid-block, so the block runs
            // again over it: the re-run must keep its order_id.
            let numbers = mongo.col::<Document>("cipher_numbers");
            numbers
                .insert_one(doc! { "_id": 7_i64, "order_id": "ORDER_A" })
                .await
                .expect("insert a claimed number");

            assert_eq!(
                super::run_migrations(&mongo, 74).await,
                super::LATEST_REVISION
            );
            assert_eq!(
                super::run_migrations(&mongo, 74).await,
                super::LATEST_REVISION,
                "a re-run"
            );

            assert_eq!(numbers.count_documents(doc! {}).await.expect("count"), 1000);
            assert_eq!(
                numbers
                    .count_documents(doc! {
                        "_id": { "$type": "long", "$gte": 1_i64, "$lte": 1000_i64 }
                    })
                    .await
                    .expect("count"),
                1000,
                "every number 1..=1000, stored as Int64 like the model's u32"
            );
            assert_eq!(
                numbers
                    .count_documents(doc! { "order_id": { "$exists": true } })
                    .await
                    .expect("count"),
                1,
                "the seed leaves every other number unclaimed"
            );
            assert_eq!(
                numbers
                    .find_one(doc! { "_id": 7_i64 })
                    .await
                    .expect("find")
                    .expect("number 7"),
                doc! { "_id": 7_i64, "order_id": "ORDER_A" },
                "the seed must never touch an order_id"
            );
            // `doc!` makes Int32 of a bare u32; equality still matches.
            assert!(numbers
                .find_one(doc! { "_id": 7_i32 })
                .await
                .expect("find")
                .is_some());

            for (collection, want) in [
                (
                    "payment_orders",
                    vec![
                        "_id_",
                        "payment_orders_intent_unique",
                        "payment_orders_session_unique",
                        "payment_orders_state_created",
                        "payment_orders_user",
                    ],
                ),
                (
                    "cipher_numbers",
                    vec!["_id_", "cipher_numbers_order_unique"],
                ),
                (
                    "cipher_memberships",
                    vec!["_id_", "cipher_memberships_number_unique"],
                ),
                (
                    "payment_events",
                    vec!["_id_", "payment_events_state_received"],
                ),
            ] {
                let mut names = mongo
                    .col::<Document>(collection)
                    .list_index_names()
                    .await
                    .expect("list indexes");
                names.sort_unstable();
                assert_eq!(names, want, "{collection} indexes");
            }

            let orders = mongo.col::<Document>("payment_orders");
            orders
                .insert_many(vec![doc! { "_id": "O1" }, doc! { "_id": "O2" }])
                .await
                .expect("two orders without a session or an intent");
            orders
                .insert_one(doc! {
                    "_id": "O3",
                    "checkout_session_id": "cs_1",
                    "payment_intent_id": "pi_1"
                })
                .await
                .expect("an order with a session and an intent");
            assert!(
                orders
                    .insert_one(doc! { "_id": "O4", "checkout_session_id": "cs_1" })
                    .await
                    .is_err(),
                "a second order on one Checkout Session"
            );
            assert!(
                orders
                    .insert_one(doc! { "_id": "O5", "payment_intent_id": "pi_1" })
                    .await
                    .is_err(),
                "a second order on one PaymentIntent"
            );

            assert!(
                numbers
                    .update_one(
                        doc! { "_id": 8_i64 },
                        doc! { "$set": { "order_id": "ORDER_A" } }
                    )
                    .await
                    .is_err(),
                "a second number for one order"
            );
            numbers
                .update_one(
                    doc! { "_id": 8_i64 },
                    doc! { "$set": { "order_id": "ORDER_B" } },
                )
                .await
                .expect("another order claims another number");

            let memberships = mongo.col::<Document>("cipher_memberships");
            memberships
                .insert_one(doc! { "_id": "U1", "number": 7_i64 })
                .await
                .expect("a member");
            assert!(
                memberships
                    .insert_one(doc! { "_id": "U2", "number": 7_i64 })
                    .await
                    .is_err(),
                "a second member on one number"
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The dev-database trap (audit C5): a database stored at revision 74
    /// WITHOUT `server_audit_log` (it ran a pre-rebase protected-channels
    /// build, so upstream's revision 73 never ran) makes the migration panic
    /// with a message naming the trap and the fix (reset to 72), and the
    /// protected-channels revision does not run. The same database WITH the
    /// collection (upstream's own revision 74) migrates to the latest.
    /// Control: the check removed (the first run returns the latest
    /// revision).
    #[tokio::test]
    async fn revision_74_without_the_audit_log_is_refused_as_the_dev_database_trap() {
        use futures::FutureExt;

        // Named by hand for the same 63-character reason as revision 70's.
        let db = crate::DatabaseInfo::Test("migration_rev74_dev_trap".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            let migration = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 74))
                .catch_unwind()
                .await;
            let Err(payload) = migration else {
                panic!("revision 74 without server_audit_log must be refused");
            };
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or_default();
            for needle in [
                "revision 74",
                "server_audit_log",
                "dev-database trap",
                "revision to 72",
            ] {
                assert!(
                    message.contains(needle),
                    "the panic must name `{needle}`: {message}"
                );
            }
            let collections = mongo
                .db()
                .list_collection_names()
                .await
                .expect("list collections");
            assert!(
                !collections.iter().any(|name| name == "channel_seats"),
                "revision 75 must not run past the refusal: {collections:?}"
            );

            mongo
                .db()
                .create_collection("server_audit_log")
                .await
                .expect("create server_audit_log");
            assert_eq!(
                super::run_migrations(&mongo, 74).await,
                super::LATEST_REVISION,
                "upstream's revision 74 (with server_audit_log) migrates"
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 75 (docs/protected-channels-design.md 2.7) on a database in
    /// the revision-55 shape: kind backfilled to "Call" without touching a
    /// kind already set, the open-group index swapped from per-channel to
    /// per-(channel, kind), the three protected-channel collections created,
    /// and a second run succeeds.
    #[tokio::test]
    async fn revision_75_swaps_the_open_group_index_and_is_rerunnable() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev75_protected".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // The revision-55 shape: the old per-channel index.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "mls_groups",
                    "indexes": [
                        {
                            "key": { "channel_id": 1_i32 },
                            "name": "open_channel_group",
                            "unique": true,
                            "partialFilterExpression": { "open": true }
                        }
                    ]
                })
                .await
                .expect("create the revision-55 index");

            let groups = mongo.col::<Document>("mls_groups");
            groups
                .insert_many(vec![
                    doc! { "_id": "G1", "channel_id": "C1", "open": true },
                    doc! { "_id": "G2", "channel_id": "C2", "open": false, "kind": "Text" },
                ])
                .await
                .expect("insert groups");

            super::run_migrations(&mongo, 75).await;

            let kind = |id: &'static str| {
                let groups = groups.clone();
                async move {
                    groups
                        .find_one(doc! { "_id": id })
                        .await
                        .expect("find")
                        .expect("group")
                        .get_str("kind")
                        .expect("kind")
                        .to_string()
                }
            };
            assert_eq!(
                kind("G1").await,
                "Call",
                "a kind-less group is a Call group"
            );
            assert_eq!(
                kind("G2").await,
                "Text",
                "an existing kind is never overwritten"
            );

            let indexes = groups.list_index_names().await.expect("list indexes");
            assert!(
                indexes.iter().any(|name| name == "open_channel_kind_group"),
                "{indexes:?}"
            );
            assert!(
                !indexes.iter().any(|name| name == "open_channel_group"),
                "{indexes:?}"
            );

            // A Text group may now open beside the open Call group in C1 ...
            let text = doc! { "_id": "G3", "channel_id": "C1", "open": true, "kind": "Text" };
            groups
                .insert_one(text)
                .await
                .expect("an open Text group beside an open Call group");
            // ... but a second open Call group in C1 is still refused.
            let call = doc! { "_id": "G4", "channel_id": "C1", "open": true, "kind": "Call" };
            assert!(
                groups.insert_one(call).await.is_err(),
                "a second open Call group in one channel must be refused"
            );

            let collections = mongo
                .db()
                .list_collection_names()
                .await
                .expect("list collections");
            for name in [
                "channel_entitlements",
                "channel_seats",
                "channel_seat_lists",
            ] {
                assert!(
                    collections.iter().any(|collection| collection == name),
                    "{name} missing from {collections:?}"
                );
            }

            let entitlements = mongo.col::<Document>("channel_entitlements");
            entitlements
                .insert_one(doc! { "_id": "E1", "channel_id": "C1" })
                .await
                .expect("insert an entitlement");
            assert!(
                entitlements
                    .insert_one(doc! { "_id": "E2", "channel_id": "C1" })
                    .await
                    .is_err(),
                "a second entitlement for one channel must be refused"
            );

            // Re-run: the old index is already gone, which must not panic.
            super::run_migrations(&mongo, 75).await;
            assert_eq!(
                kind("G3").await,
                "Text",
                "a re-run leaves Text groups alone"
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The `messages` index named `PROTECTED_NONCE_INDEX_NAME`, read back
    /// through `listIndexes`; `None` when there is none.
    async fn nonce_index(mongo: &crate::MongoDb) -> Option<Document> {
        // The crate-internal path the message drivers use.
        use crate::models::admin_migrations::PROTECTED_NONCE_INDEX_NAME;

        let listed = mongo
            .db()
            .run_command(doc! { "listIndexes": "messages" })
            .await
            .expect("listIndexes");
        listed
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .expect("a listIndexes first batch")
            .iter()
            .find_map(|index| match index {
                Bson::Document(index)
                    if index.get_str("name").ok() == Some(PROTECTED_NONCE_INDEX_NAME) =>
                {
                    Some(index.clone())
                }
                _ => None,
            })
    }

    /// Decision 15's index, spelled out here rather than read from
    /// `protected_nonce_index()`, so a drift in the shared spec fails.
    fn assert_is_the_protected_nonce_index(index: &Document) {
        // Ordered: key order is part of an index's identity.
        let key: Vec<(&str, &Bson)> = index
            .get_document("key")
            .expect("key")
            .iter()
            .map(|(field, order)| (field.as_str(), order))
            .collect();
        assert_eq!(
            key,
            vec![("channel", &Bson::Int32(1)), ("nonce", &Bson::Int32(1))],
            "keyed on (channel, message-level nonce), in that order: {index:?}"
        );
        assert_eq!(
            index.get_bool("unique").ok(),
            Some(true),
            "unique: {index:?}"
        );
        assert_eq!(
            index.get_document("partialFilterExpression").ok(),
            Some(&doc! { "encrypted": { "$exists": true } }),
            "only messages carrying `encrypted` are indexed: {index:?}"
        );
    }

    /// A fresh database (init.rs) carries the protected-message replay
    /// index (docs/protected-channels-design.md 3.10).
    #[tokio::test]
    async fn init_creates_the_protected_nonce_index() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_nonce_index".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;

            let index = nonce_index(&mongo)
                .await
                .expect("init.rs must create the replay index");
            assert_is_the_protected_nonce_index(&index);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 75 builds the same index over existing history whose
    /// plaintext nonces repeat (they were never unique), and a second run
    /// over the index it already built succeeds.
    #[tokio::test]
    async fn revision_75_creates_the_protected_nonce_index_and_is_rerunnable() {
        let db = crate::DatabaseInfo::Test("migration_rev75_nonce_index".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // Revision 75's drop of the old mls_groups index needs the
            // collection; the missing index itself is tolerated.
            mongo
                .db()
                .create_collection("mls_groups")
                .await
                .expect("create mls_groups");

            mongo
                .col::<Document>("messages")
                .insert_many(vec![
                    doc! { "_id": "M1", "channel": "C1", "nonce": "N1", "content": "a" },
                    doc! { "_id": "M2", "channel": "C1", "nonce": "N1", "content": "b" },
                ])
                .await
                .expect("insert plaintext history");

            super::run_migrations(&mongo, 75).await;
            let index = nonce_index(&mongo)
                .await
                .expect("revision 75 must create the replay index");
            assert_is_the_protected_nonce_index(&index);

            super::run_migrations(&mongo, 75).await;
            let index = nonce_index(&mongo)
                .await
                .expect("the replay index survives a re-run");
            assert_is_the_protected_nonce_index(&index);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// A same-named index that does not enforce the guard (here: not
    /// unique) makes revision 75 panic, so the revision is never advanced
    /// over it. Re-running is a no-op only over the exact index.
    #[tokio::test]
    async fn revision_75_refuses_a_conflicting_nonce_index() {
        use crate::models::admin_migrations::{protected_nonce_index, PROTECTED_NONCE_INDEX_NAME};
        use futures::FutureExt;

        let db = crate::DatabaseInfo::Test("migration_rev75_nonce_conflict".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            mongo
                .db()
                .create_collection("mls_groups")
                .await
                .expect("create mls_groups");

            let mut weak = protected_nonce_index();
            weak.insert("unique", false);
            mongo
                .db()
                .run_command(doc! { "createIndexes": "messages", "indexes": [weak] })
                .await
                .expect("create a non-unique index under the name");

            let migration = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 75))
                .catch_unwind()
                .await;
            let Err(payload) = migration else {
                panic!("revision 75 must refuse a non-unique {PROTECTED_NONCE_INDEX_NAME}");
            };
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or_default();
            assert!(
                message.contains(PROTECTED_NONCE_INDEX_NAME),
                "the panic must come from the replay index step: {message}"
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// With the index in place, a second message carrying `encrypted` under
    /// a (channel, nonce) already used is a duplicate-key error naming the
    /// index. The key is the message-level nonce, not `encrypted.nonce`;
    /// plaintext messages and other channels are unconstrained. Raw inserts:
    /// the driver mapping to `DuplicateNonce` belongs to the message drivers.
    #[tokio::test]
    async fn protected_nonce_index_refuses_only_an_encrypted_duplicate() {
        use crate::models::admin_migrations::{protected_nonce_index, PROTECTED_NONCE_INDEX_NAME};
        use crate::mongodb::error::{ErrorKind, WriteFailure};

        let db = crate::DatabaseInfo::Test("migration_nonce_index_dupes".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "messages",
                    "indexes": [protected_nonce_index()]
                })
                .await
                .expect("create the replay index");

            let payload = |aead_nonce: &str| {
                doc! {
                    "v": 1_i32,
                    "group_id": "G",
                    "epoch": 0_i64,
                    "sender_device_id": "D",
                    "nonce": aead_nonce,
                    "ciphertext": "X",
                    "sig": "S"
                }
            };
            let messages = mongo.col::<Document>("messages");

            messages
                .insert_one(doc! { "_id": "M1", "channel": "C1", "nonce": "N1", "encrypted": payload("A1") })
                .await
                .expect("the first protected message");

            // Same (channel, nonce), a different AEAD nonce: still a replay.
            let error = messages
                .insert_one(doc! { "_id": "M2", "channel": "C1", "nonce": "N1", "encrypted": payload("A2") })
                .await
                .expect_err("a second protected message with the same (channel, nonce)");
            match *error.kind {
                ErrorKind::Write(WriteFailure::WriteError(ref write)) => {
                    assert_eq!(write.code, 11000, "{error:?}");
                    assert!(
                        write.message.contains(PROTECTED_NONCE_INDEX_NAME),
                        "the duplicate must name the replay index: {error:?}"
                    );
                }
                _ => panic!("expected a duplicate-key write error: {error:?}"),
            }

            for (allowed, why) in [
                (
                    doc! { "_id": "M3", "channel": "C1", "nonce": "N2", "encrypted": payload("A1") },
                    "a repeated AEAD nonce under a new message nonce",
                ),
                (
                    doc! { "_id": "M4", "channel": "C2", "nonce": "N1", "encrypted": payload("A3") },
                    "the same nonce in another channel",
                ),
                (
                    doc! { "_id": "P1", "channel": "C1", "nonce": "N1", "content": "a" },
                    "a plaintext message reusing a protected message's nonce",
                ),
                (
                    doc! { "_id": "P2", "channel": "C1", "nonce": "N3", "content": "b" },
                    "a plaintext message",
                ),
                (
                    doc! { "_id": "P3", "channel": "C1", "nonce": "N3", "content": "c" },
                    "a second plaintext message with the same (channel, nonce)",
                ),
            ] {
                messages
                    .insert_one(allowed)
                    .await
                    .unwrap_or_else(|error| panic!("{why} must insert: {error:?}"));
            }
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 76 must create the Prot collections and every S5a index
    /// with its exact name and spec, starting from a database at 75 (after
    /// the protected-channels block), and be a no-op when
    /// re-run over a populated ledger. Control: drop `"unique": true` from
    /// `prot_ledger_key_unique` and the spec check fails; past it, the
    /// second posting with one key would be accepted.
    #[tokio::test]
    async fn revision_76_creates_the_prot_indexes() {
        // One index as listIndexes reports it: name, key fields in order,
        // unique, partial filter.
        type Spec = (String, Vec<(String, Bson)>, bool, Option<Document>);

        // Every index of `collection`, sorted by name.
        async fn specs(mongo: &crate::MongoDb, collection: &str) -> Vec<Spec> {
            let reply = mongo
                .db()
                .run_command(doc! { "listIndexes": collection })
                .await
                .expect("listIndexes");
            let mut specs: Vec<Spec> = reply
                .get_document("cursor")
                .and_then(|cursor| cursor.get_array("firstBatch"))
                .expect("the first batch")
                .iter()
                .map(|index| {
                    let index = index.as_document().expect("an index document");
                    (
                        index.get_str("name").expect("name").to_string(),
                        index
                            .get_document("key")
                            .expect("key")
                            .iter()
                            .map(|(field, order)| (field.clone(), order.clone()))
                            .collect(),
                        index.get_bool("unique").unwrap_or(false),
                        index.get_document("partialFilterExpression").ok().cloned(),
                    )
                })
                .collect();
            specs.sort_by(|a, b| a.0.cmp(&b.0));
            specs
        }

        fn spec(name: &str, key: &[(&str, i32)], unique: bool, partial: Option<Document>) -> Spec {
            (
                name.to_string(),
                key.iter()
                    .map(|(field, order)| (field.to_string(), Bson::Int32(*order)))
                    .collect(),
                unique,
                partial,
            )
        }

        // Named by hand for the same 63-character reason as revision 70's.
        let db = crate::DatabaseInfo::Test("migration_rev76_prot".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(
                super::run_migrations(&mongo, 75).await,
                super::LATEST_REVISION
            );

            let want_ledger = vec![
                spec("_id_", &[("_id", 1)], false, None),
                spec(
                    "prot_ledger_credit_id",
                    &[("credit", 1), ("_id", -1)],
                    false,
                    None,
                ),
                spec(
                    "prot_ledger_credit_kind_created",
                    &[("credit", 1), ("kind", 1), ("created_at", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_ledger_debit_id",
                    &[("debit", 1), ("_id", -1)],
                    false,
                    None,
                ),
                spec("prot_ledger_key_unique", &[("key", 1)], true, None),
                spec(
                    "prot_ledger_membership",
                    &[("ref.membership_order_id", 1)],
                    false,
                    Some(doc! { "ref.membership_order_id": { "$type": "string" } }),
                ),
                spec(
                    "prot_ledger_order",
                    &[("ref.order_id", 1)],
                    false,
                    Some(doc! { "ref.order_id": { "$type": "string" } }),
                ),
                spec(
                    "prot_ledger_pledge",
                    &[("ref.pledge_id", 1)],
                    false,
                    Some(doc! { "ref.pledge_id": { "$type": "string" } }),
                ),
                spec(
                    "prot_ledger_tank_debit_created",
                    &[("ref.tank_id", 1), ("debit", 1), ("created_at", 1)],
                    false,
                    Some(doc! { "ref.tank_id": { "$type": "string" } }),
                ),
                spec(
                    "prot_ledger_tank_id",
                    &[("ref.tank_id", 1), ("_id", -1)],
                    false,
                    Some(doc! { "ref.tank_id": { "$type": "string" } }),
                ),
            ];
            let want_accounts = vec![spec("_id_", &[("_id", 1)], false, None)];

            assert_eq!(specs(&mongo, "prot_ledger").await, want_ledger);
            assert_eq!(specs(&mongo, "prot_accounts").await, want_accounts);

            // The unique key is what stops one posting from landing twice.
            let ledger = mongo.col::<Document>("prot_ledger");
            ledger
                .insert_many(vec![
                    doc! { "_id": "R1", "key": "purchase:O1", "ref": { "order_id": "O1" } },
                    doc! { "_id": "R2", "key": "purchase:O2" },
                    doc! { "_id": "R3", "key": "adjust:A1" },
                ])
                .await
                .expect("three postings with distinct keys, two without an order");
            assert!(
                ledger
                    .insert_one(doc! { "_id": "R4", "key": "purchase:O1" })
                    .await
                    .is_err(),
                "a second posting with one key"
            );

            // Re-running over a populated ledger changes nothing.
            assert_eq!(
                super::run_migrations(&mongo, 75).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_eq!(specs(&mongo, "prot_ledger").await, want_ledger);
            assert_eq!(specs(&mongo, "prot_accounts").await, want_accounts);
            assert_eq!(ledger.count_documents(doc! {}).await.expect("count"), 3);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 79 must create the Prot tank collections and every S5b index
    /// with its exact name and spec, starting from a database at 78 (the Prot
    /// ledger already built), leave the S5a ledger indexes as they were, and
    /// be a no-op when re-run. Control: drop `prot_tanks_target_unique` and
    /// the spec check fails; past it, a second tank for one target would be
    /// accepted.
    #[tokio::test]
    async fn revision_79_creates_the_prot_tank_indexes() {
        // One index as listIndexes reports it: name, key fields in order,
        // unique, partial filter.
        type Spec = (String, Vec<(String, Bson)>, bool, Option<Document>);

        // Every index of `collection`, sorted by name.
        async fn specs(mongo: &crate::MongoDb, collection: &str) -> Vec<Spec> {
            let reply = mongo
                .db()
                .run_command(doc! { "listIndexes": collection })
                .await
                .expect("listIndexes");
            let mut specs: Vec<Spec> = reply
                .get_document("cursor")
                .and_then(|cursor| cursor.get_array("firstBatch"))
                .expect("the first batch")
                .iter()
                .map(|index| {
                    let index = index.as_document().expect("an index document");
                    (
                        index.get_str("name").expect("name").to_string(),
                        index
                            .get_document("key")
                            .expect("key")
                            .iter()
                            .map(|(field, order)| (field.clone(), order.clone()))
                            .collect(),
                        index.get_bool("unique").unwrap_or(false),
                        index.get_document("partialFilterExpression").ok().cloned(),
                    )
                })
                .collect();
            specs.sort_by(|a, b| a.0.cmp(&b.0));
            specs
        }

        fn spec(name: &str, key: &[(&str, i32)], unique: bool, partial: Option<Document>) -> Spec {
            (
                name.to_string(),
                key.iter()
                    .map(|(field, order)| (field.to_string(), Bson::Int32(*order)))
                    .collect(),
                unique,
                partial,
            )
        }

        // Named by hand for the same 63-character reason as revision 70's.
        let db = crate::DatabaseInfo::Test("migration_rev79_prot_tank".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // A database at 78 already holds the revision 76 ledger.
            for collection in super::PROT_COLLECTIONS {
                mongo
                    .db()
                    .create_collection(collection)
                    .await
                    .expect("create a Prot collection");
            }
            super::create_prot_indexes(&mongo.db())
                .await
                .expect("the revision 76 indexes");
            let ledger_before = specs(&mongo, "prot_ledger").await;

            assert_eq!(
                super::run_migrations(&mongo, 78).await,
                super::LATEST_REVISION
            );

            let collections = mongo
                .db()
                .list_collection_names()
                .await
                .expect("list collections");
            for name in super::PROT_TANK_COLLECTIONS {
                assert!(
                    collections.iter().any(|collection| collection == name),
                    "{name} missing from {collections:?}"
                );
            }

            // The S5a ledger indexes stay, the three tank ones join them.
            let mut want_ledger = ledger_before.clone();
            want_ledger.extend([
                spec(
                    "prot_ledger_pledge",
                    &[("ref.pledge_id", 1)],
                    false,
                    Some(doc! { "ref.pledge_id": { "$type": "string" } }),
                ),
                spec(
                    "prot_ledger_tank_debit_created",
                    &[("ref.tank_id", 1), ("debit", 1), ("created_at", 1)],
                    false,
                    Some(doc! { "ref.tank_id": { "$type": "string" } }),
                ),
                spec(
                    "prot_ledger_tank_id",
                    &[("ref.tank_id", 1), ("_id", -1)],
                    false,
                    Some(doc! { "ref.tank_id": { "$type": "string" } }),
                ),
            ]);
            want_ledger.sort_by(|a, b| a.0.cmp(&b.0));
            let want_pledges = vec![
                spec("_id_", &[("_id", 1)], false, None),
                spec(
                    "prot_pledges_goal_state",
                    &[("goal_id", 1), ("state", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_pledges_user_state",
                    &[("user_id", 1), ("state", 1), ("_id", -1)],
                    false,
                    None,
                ),
            ];
            let want_tanks = vec![
                spec("_id_", &[("_id", 1)], false, None),
                spec("prot_tanks_server", &[("server_id", 1)], false, None),
                spec(
                    "prot_tanks_stage_id",
                    &[("stage", 1), ("_id", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_tanks_stage_next_burn",
                    &[("stage", 1), ("next_burn_day", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_tanks_stage_purge",
                    &[("stage", 1), ("purge_passes", 1), ("_id", 1)],
                    false,
                    None,
                ),
                spec("prot_tanks_target_unique", &[("target_key", 1)], true, None),
            ];
            let want_goals = vec![
                spec("_id_", &[("_id", 1)], false, None),
                spec(
                    "prot_goals_open_key_unique",
                    &[("open_key", 1)],
                    true,
                    Some(doc! { "open_key": { "$type": "string" } }),
                ),
                spec(
                    "prot_goals_server_state",
                    &[("server_id", 1), ("state", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_goals_state_deadline",
                    &[("state", 1), ("deadline_at", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_goals_state_launch_deadline",
                    &[("state", 1), ("launch_deadline_at", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_goals_state_launched",
                    &[("state", 1), ("launched_at", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_goals_tank_state",
                    &[("tank_id", 1), ("state", 1)],
                    false,
                    Some(doc! { "tank_id": { "$type": "string" } }),
                ),
            ];
            let want_id_only = vec![spec("_id_", &[("_id", 1)], false, None)];
            let wanted: Vec<(&str, Vec<Spec>)> = vec![
                ("prot_ledger", want_ledger),
                ("prot_pledges", want_pledges),
                ("prot_tanks", want_tanks),
                ("prot_goals", want_goals),
                ("prot_notices", want_id_only.clone()),
                ("prot_contributor_prefs", want_id_only.clone()),
                ("prot_runtime", want_id_only),
            ];
            for (collection, want) in &wanted {
                assert_eq!(
                    &specs(&mongo, collection).await,
                    want,
                    "{collection} indexes"
                );
            }

            // The unique target key is what stops a second tank for one
            // channel.
            let tanks = mongo.col::<Document>("prot_tanks");
            tanks
                .insert_one(doc! { "_id": "T1", "target_key": "channel:C1" })
                .await
                .expect("the first tank for C1");
            assert!(
                tanks
                    .insert_one(doc! { "_id": "T2", "target_key": "channel:C1" })
                    .await
                    .is_err(),
                "a second tank for one target"
            );

            // One open goal per key; closed goals (no key) never collide.
            let goals = mongo.col::<Document>("prot_goals");
            goals
                .insert_many(vec![
                    doc! { "_id": "G1", "open_key": "launch:S1" },
                    doc! { "_id": "G2", "server_id": "S1" },
                    doc! { "_id": "G3", "server_id": "S1" },
                ])
                .await
                .expect("one open goal and two closed ones");
            assert!(
                goals
                    .insert_one(doc! { "_id": "G4", "open_key": "launch:S1" })
                    .await
                    .is_err(),
                "a second open goal with one key"
            );

            // Re-running over populated collections changes nothing.
            assert_eq!(
                super::run_migrations(&mongo, 78).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            for (collection, want) in &wanted {
                assert_eq!(
                    &specs(&mongo, collection).await,
                    want,
                    "{collection} indexes after a re-run"
                );
            }
            assert_eq!(tanks.count_documents(doc! {}).await.expect("count"), 1);
            assert_eq!(goals.count_documents(doc! {}).await.expect("count"), 3);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 81 must create the Prot in-app purchase collections and every
    /// S6 index with its exact name and spec, starting from a database at 81
    /// (the Prot ledger, tanks and S4 already built), leave the earlier Prot
    /// indexes as they were, and be a no-op when re-run. Control: drop
    /// `prot_store_intents_token_unique` and the spec check fails; past it, a
    /// second intent with one token would be accepted.
    #[tokio::test]
    async fn revision_81_creates_the_prot_store_indexes() {
        // One index as listIndexes reports it: name, key fields in order,
        // unique, partial filter.
        type Spec = (String, Vec<(String, Bson)>, bool, Option<Document>);

        // Every index of `collection`, sorted by name.
        async fn specs(mongo: &crate::MongoDb, collection: &str) -> Vec<Spec> {
            let reply = mongo
                .db()
                .run_command(doc! { "listIndexes": collection })
                .await
                .expect("listIndexes");
            let mut specs: Vec<Spec> = reply
                .get_document("cursor")
                .and_then(|cursor| cursor.get_array("firstBatch"))
                .expect("the first batch")
                .iter()
                .map(|index| {
                    let index = index.as_document().expect("an index document");
                    (
                        index.get_str("name").expect("name").to_string(),
                        index
                            .get_document("key")
                            .expect("key")
                            .iter()
                            .map(|(field, order)| (field.clone(), order.clone()))
                            .collect(),
                        index.get_bool("unique").unwrap_or(false),
                        index.get_document("partialFilterExpression").ok().cloned(),
                    )
                })
                .collect();
            specs.sort_by(|a, b| a.0.cmp(&b.0));
            specs
        }

        fn spec(name: &str, key: &[(&str, i32)], unique: bool, partial: Option<Document>) -> Spec {
            (
                name.to_string(),
                key.iter()
                    .map(|(field, order)| (field.to_string(), Bson::Int32(*order)))
                    .collect(),
                unique,
                partial,
            )
        }

        // Named by hand for the same 63-character reason as revision 70's.
        let db = crate::DatabaseInfo::Test("migration_rev81_prot_store".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // A database at 81 already holds the revision 76 ledger, the
            // revision 79 tanks and S4's revision 80 collections.
            let earlier_collections = super::PROT_COLLECTIONS
                .into_iter()
                .chain(super::PROT_TANK_COLLECTIONS);
            for collection in earlier_collections.clone() {
                mongo
                    .db()
                    .create_collection(collection)
                    .await
                    .expect("create a Prot collection");
            }
            super::create_prot_indexes(&mongo.db())
                .await
                .expect("the revision 76 indexes");
            super::create_prot_tank_indexes(&mongo.db())
                .await
                .expect("the revision 79 indexes");
            let mut earlier = Vec::new();
            for collection in earlier_collections {
                earlier.push((collection, specs(&mongo, collection).await));
            }

            assert_eq!(
                super::run_migrations(&mongo, 81).await,
                super::LATEST_REVISION
            );

            let collections = mongo
                .db()
                .list_collection_names()
                .await
                .expect("list collections");
            for name in super::PROT_STORE_COLLECTIONS {
                assert!(
                    collections.iter().any(|collection| collection == name),
                    "{name} missing from {collections:?}"
                );
            }

            // S6 adds no index to an earlier Prot collection.
            for (collection, before) in &earlier {
                assert_eq!(
                    &specs(&mongo, collection).await,
                    before,
                    "{collection} indexes are untouched"
                );
            }

            let want_intents = vec![
                spec("_id_", &[("_id", 1)], false, None),
                spec(
                    "prot_store_intents_state_expires",
                    &[("state", 1), ("expires_at", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_store_intents_token_unique",
                    &[("token", 1)],
                    true,
                    None,
                ),
                spec(
                    "prot_store_intents_user_state",
                    &[("user_id", 1), ("state", 1)],
                    false,
                    None,
                ),
            ];
            let want_purchases = vec![
                spec("_id_", &[("_id", 1)], false, None),
                spec(
                    "prot_store_purchases_needs_action",
                    &[("needs_action", 1), ("updated_at", -1)],
                    false,
                    Some(doc! { "needs_action": { "$type": "string" } }),
                ),
                spec(
                    "prot_store_purchases_sandbox_user",
                    &[("user_id", 1), ("environment", 1), ("state", 1)],
                    false,
                    Some(doc! { "environment": "Sandbox" }),
                ),
                spec(
                    "prot_store_purchases_state_store",
                    &[("state", 1), ("store", 1), ("created_at", 1)],
                    false,
                    None,
                ),
                spec(
                    "prot_store_purchases_unconsumed",
                    &[("unconsumed", 1), ("user_id", 1), ("credited_at", 1)],
                    false,
                    Some(doc! { "unconsumed": { "$eq": true } }),
                ),
                spec(
                    "prot_store_purchases_user_created",
                    &[("user_id", 1), ("created_at", -1)],
                    false,
                    None,
                ),
            ];
            let want_cursors = vec![spec("_id_", &[("_id", 1)], false, None)];
            let wanted: Vec<(&str, Vec<Spec>)> = vec![
                ("prot_store_intents", want_intents),
                ("prot_store_purchases", want_purchases),
                ("prot_store_cursors", want_cursors),
            ];
            for (collection, want) in &wanted {
                assert_eq!(
                    &specs(&mongo, collection).await,
                    want,
                    "{collection} indexes"
                );
            }

            // The unique token is what makes an intent token one-time.
            let intents = mongo.col::<Document>("prot_store_intents");
            intents
                .insert_many(vec![
                    doc! { "_id": "I1", "token": "t-1", "state": "Open" },
                    doc! { "_id": "I2", "token": "t-2", "state": "Open" },
                ])
                .await
                .expect("two intents with distinct tokens");
            assert!(
                intents
                    .insert_one(doc! { "_id": "I3", "token": "t-1", "state": "Open" })
                    .await
                    .is_err(),
                "a second intent with one token"
            );

            // Re-running over populated collections changes nothing.
            assert_eq!(
                super::run_migrations(&mongo, 81).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            for (collection, want) in &wanted {
                assert_eq!(
                    &specs(&mongo, collection).await,
                    want,
                    "{collection} indexes after a re-run"
                );
            }
            assert_eq!(intents.count_documents(doc! {}).await.expect("count"), 2);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The protected-servers chain (S2 78/79, the Prot tanks 79/80, protected
    /// channels S4 80/81, the Prot store 81/82; passkeys 82/83 and protected
    /// channels S3 83/84 follow it). A database already at LATEST_REVISION
    /// runs no block: the only collections that appear are those of the
    /// Protected server indexes, which every start creates (their own test
    /// checks them). A database at exactly 79 (S2
    /// migrated, the Prot tanks not yet) runs the Prot tank block and the
    /// later ones, never the S2 block (its collections are not created), and
    /// ends at LATEST_REVISION. Back at 80 the tank block does not run: a
    /// dropped tank index stays gone.
    #[tokio::test]
    async fn revision_79_runs_the_prot_tank_block_and_the_latest_runs_nothing() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev79_to_80".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            let collections = || {
                let mongo = mongo.clone();
                async move {
                    let mut names = mongo
                        .db()
                        .list_collection_names()
                        .await
                        .expect("list collections");
                    names.sort_unstable();
                    names
                }
            };
            let index_names = |collection: &'static str| {
                let mongo = mongo.clone();
                async move {
                    let mut names = mongo
                        .col::<Document>(collection)
                        .list_index_names()
                        .await
                        .expect("list indexes");
                    names.sort_unstable();
                    names
                }
            };

            // Already at LATEST_REVISION: no block runs
            let every_start = [
                "server_slots",
                "channel_reservations",
                "server_seat_requests",
                "protected_server_egress",
                "protected_channel_blobs",
                "channels",
                "channel_entitlements",
                "e2ee_queue",
                "servers",
                "ratelimit_events",
            ];
            let mut before = collections().await;
            before.retain(|name| !every_start.contains(&name.as_str()));
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            let mut ran = collections().await;
            ran.retain(|name| !every_start.contains(&name.as_str()));
            assert_eq!(ran, before, "a database at LATEST_REVISION runs no block");

            // At exactly 79: the Prot tank block and the later ones, never S2's
            assert_eq!(
                super::run_migrations(&mongo, 79).await,
                super::LATEST_REVISION
            );
            let after = collections().await;
            for name in super::PROT_TANK_COLLECTIONS {
                assert!(
                    after.iter().any(|collection| collection == name),
                    "{name} missing from {after:?}"
                );
            }
            for name in ["channel_seats", "mls_commits"] {
                assert!(
                    !after.iter().any(|collection| collection == name),
                    "the S2 block ran on a database at 79: {name} in {after:?}"
                );
            }
            assert_eq!(
                index_names("prot_tanks").await,
                [
                    "_id_",
                    "prot_tanks_server",
                    "prot_tanks_stage_id",
                    "prot_tanks_stage_next_burn",
                    "prot_tanks_stage_purge",
                    "prot_tanks_target_unique",
                ]
            );
            assert_eq!(
                index_names("prot_goals").await,
                [
                    "_id_",
                    "prot_goals_open_key_unique",
                    "prot_goals_server_state",
                    "prot_goals_state_deadline",
                    "prot_goals_state_launch_deadline",
                    "prot_goals_state_launched",
                    "prot_goals_tank_state",
                ]
            );
            assert_eq!(
                index_names("prot_pledges").await,
                ["_id_", "prot_pledges_goal_state", "prot_pledges_user_state"]
            );

            // At 80 the Prot tank block does not run: a dropped index stays
            // gone
            mongo
                .db()
                .run_command(
                    doc! { "dropIndexes": "prot_tanks", "index": "prot_tanks_target_unique" },
                )
                .await
                .expect("drop a tank index");
            assert_eq!(
                super::run_migrations(&mongo, 80).await,
                super::LATEST_REVISION
            );
            assert!(!index_names("prot_tanks")
                .await
                .iter()
                .any(|name| name == "prot_tanks_target_unique"));
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The index named `name` on `collection`, read back through
    /// `listIndexes`; `None` when there is none.
    async fn named_index(mongo: &crate::MongoDb, collection: &str, name: &str) -> Option<Document> {
        let listed = mongo
            .db()
            .run_command(doc! { "listIndexes": collection })
            .await
            .expect("listIndexes");
        listed
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .expect("a listIndexes first batch")
            .iter()
            .find_map(|index| match index {
                Bson::Document(index) if index.get_str("name").ok() == Some(name) => {
                    Some(index.clone())
                }
                _ => None,
            })
    }

    /// `index` is a plain ascending index on exactly `want`, in that order,
    /// with no option beyond its name (not unique, not partial, not sparse).
    fn assert_plain_index(index: &Document, want: &[&str]) {
        // Ordered: key order is part of an index's identity.
        let key: Vec<(&str, &Bson)> = index
            .get_document("key")
            .expect("key")
            .iter()
            .map(|(field, order)| (field.as_str(), order))
            .collect();
        let ascending = Bson::Int32(1);
        let expected: Vec<(&str, &Bson)> = want.iter().map(|field| (*field, &ascending)).collect();
        assert_eq!(key, expected, "the key, in order: {index:?}");
        let mut options: Vec<&str> = index
            .keys()
            .map(String::as_str)
            .filter(|field| !matches!(*field, "v" | "key" | "name" | "ns"))
            .collect();
        options.sort_unstable();
        assert!(options.is_empty(), "no index options: {index:?}");
    }

    /// The two S2 indexes (docs/protected-channels-design.md 2.7 "S2
    /// migration block"), spelled out here rather than read from the shared
    /// specs, so a drift in `active_seats_index()` or `text_welcome_index()`
    /// fails.
    async fn assert_has_the_s2_indexes(mongo: &crate::MongoDb) {
        let seats = named_index(mongo, "channel_seats", "active_seats_by_channel")
            .await
            .expect("channel_seats must carry active_seats_by_channel");
        assert_plain_index(&seats, &["released_at", "channel_id"]);

        let welcome = named_index(mongo, "mls_commits", "text_welcome_lookup")
            .await
            .expect("mls_commits must carry text_welcome_lookup");
        assert_plain_index(&welcome, &["group_id", "added.device_id"]);
    }

    /// A fresh database (init.rs) carries both S2 indexes beside the
    /// existing ones.
    #[tokio::test]
    async fn init_creates_the_s2_indexes() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_s2_indexes".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_s2_indexes(&mongo).await;

            for (collection, want) in [
                (
                    "channel_seats",
                    vec!["_id_", "active_seats_by_channel", "channel_id", "user_id"],
                ),
                (
                    "mls_commits",
                    vec!["_id_", "group_epoch", "text_welcome_lookup"],
                ),
            ] {
                let mut names = mongo
                    .col::<Document>(collection)
                    .list_index_names()
                    .await
                    .expect("list indexes");
                names.sort_unstable();
                assert_eq!(names, want, "{collection} indexes");
            }
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 78 on a database in the revision-77 shape (S1 and the Prot
    /// ledger shipped, with seat rows and commits already stored, `added` an
    /// array) builds both S2 indexes and returns LATEST_REVISION. A database
    /// add-device migrated first (stored at 78) runs the block too, a second
    /// run (the stored revision unadvanced after a crash) is a no-op over
    /// them, and a database at 79 or later never runs the S2 block.
    #[tokio::test]
    async fn revision_78_creates_the_s2_indexes_and_is_rerunnable() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev78_s2_indexes".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // The revision-77 shape: revision 75's channel_seats indexes and
            // revision 55's mls_commits index, over existing rows.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "channel_seats",
                    "indexes": [
                        { "key": { "channel_id": 1_i32 }, "name": "channel_id" },
                        { "key": { "user_id": 1_i32 }, "name": "user_id" }
                    ]
                })
                .await
                .expect("create the revision-75 seat indexes");
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "mls_commits",
                    "indexes": [
                        { "key": { "group_id": 1_i32, "epoch": 1_i32 }, "name": "group_epoch" }
                    ]
                })
                .await
                .expect("create the revision-55 commit index");
            mongo
                .col::<Document>("channel_seats")
                .insert_many(vec![
                    doc! { "_id": "S1", "channel_id": "C1", "user_id": "U1" },
                    doc! { "_id": "S2", "channel_id": "C1", "user_id": "U2", "released_at": "2026-10-01T00:00:00Z" },
                ])
                .await
                .expect("insert seats");
            mongo
                .col::<Document>("mls_commits")
                .insert_many(vec![
                    doc! { "_id": "G:1", "group_id": "G", "epoch": 1_i64, "added": [
                        { "user_id": "U1", "device_id": "D1" },
                        { "user_id": "U2", "device_id": "D2" }
                    ] },
                    doc! { "_id": "G:2", "group_id": "G", "epoch": 2_i64, "added": [] },
                ])
                .await
                .expect("insert commits");

            let drop_s2_indexes = || {
                let mongo = mongo.clone();
                async move {
                    for (collection, name) in [
                        ("channel_seats", "active_seats_by_channel"),
                        ("mls_commits", "text_welcome_lookup"),
                    ] {
                        mongo
                            .db()
                            .run_command(doc! { "dropIndexes": collection, "index": name })
                            .await
                            .expect("drop an S2 index");
                    }
                }
            };

            assert_eq!(
                super::run_migrations(&mongo, 77).await,
                super::LATEST_REVISION
            );
            assert_has_the_s2_indexes(&mongo).await;

            // A database add-device migrated first (stored at 78) runs the
            // block: dropped, both indexes come back.
            drop_s2_indexes().await;
            assert_eq!(
                super::run_migrations(&mongo, 78).await,
                super::LATEST_REVISION
            );
            assert_has_the_s2_indexes(&mongo).await;

            // A re-run over the built indexes succeeds.
            assert_eq!(
                super::run_migrations(&mongo, 78).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_has_the_s2_indexes(&mongo).await;

            for (collection, want) in [
                (
                    "channel_seats",
                    vec!["_id_", "active_seats_by_channel", "channel_id", "user_id"],
                ),
                (
                    "mls_commits",
                    vec!["_id_", "group_epoch", "text_welcome_lookup"],
                ),
            ] {
                let mut names = mongo
                    .col::<Document>(collection)
                    .list_index_names()
                    .await
                    .expect("list indexes");
                names.sort_unstable();
                assert_eq!(names, want, "{collection} indexes");
            }

            // A database already past S2 (79, 80) or at LATEST_REVISION never
            // runs the S2 block: with the S2 indexes dropped, they stay gone
            // (the later blocks touch neither collection).
            drop_s2_indexes().await;
            for stored in 79..=super::LATEST_REVISION {
                assert_eq!(
                    super::run_migrations(&mongo, stored).await,
                    super::LATEST_REVISION
                );
                for (collection, want) in [
                    ("channel_seats", vec!["_id_", "channel_id", "user_id"]),
                    ("mls_commits", vec!["_id_", "group_epoch"]),
                ] {
                    let mut names = mongo
                        .col::<Document>(collection)
                        .list_index_names()
                        .await
                        .expect("list indexes");
                    names.sort_unstable();
                    assert_eq!(names, want, "{collection} indexes at {stored}");
                }
            }
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// An index that is not the S2 spec under an S2 name, or the S2 key
    /// under another name, makes revision 78 panic from the step that owns
    /// it, so the revision is never advanced over it.
    #[tokio::test]
    async fn revision_78_refuses_a_conflicting_s2_index() {
        use futures::FutureExt;

        let db = crate::DatabaseInfo::Test("migration_rev78_s2_conflict".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            let create = |collection: &'static str, index: Document| {
                let mongo = mongo.clone();
                async move {
                    mongo
                        .db()
                        .run_command(doc! { "createIndexes": collection, "indexes": [index] })
                        .await
                        .expect("create the conflicting index");
                }
            };
            let drop = |collection: &'static str, name: &'static str| {
                let mongo = mongo.clone();
                async move {
                    mongo
                        .db()
                        .run_command(doc! { "dropIndexes": collection, "index": name })
                        .await
                        .expect("drop the conflicting index");
                }
            };
            let refused_by = |step: &'static str| {
                let mongo = mongo.clone();
                async move {
                    let migration = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 78))
                        .catch_unwind()
                        .await;
                    let Err(payload) = migration else {
                        panic!("revision 78 must refuse a conflicting index ({step})");
                    };
                    let message = payload
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| payload.downcast_ref::<&str>().copied())
                        .unwrap_or_default()
                        .to_string();
                    assert!(
                        message.starts_with(&format!("Failed to create {step} index.")),
                        "the panic must come from the {step} step: {message}"
                    );
                }
            };

            // The S2 name over the wrong key order.
            create(
                "channel_seats",
                doc! { "key": { "channel_id": 1_i32, "released_at": 1_i32 }, "name": "active_seats_by_channel" },
            )
            .await;
            refused_by("channel_seats active_seats_by_channel").await;
            drop("channel_seats", "active_seats_by_channel").await;

            // The S2 key under another name.
            create(
                "channel_seats",
                doc! { "key": { "released_at": 1_i32, "channel_id": 1_i32 }, "name": "released_channel" },
            )
            .await;
            refused_by("channel_seats active_seats_by_channel").await;
            drop("channel_seats", "released_channel").await;

            // The S2 name over the wrong field.
            create(
                "mls_commits",
                doc! { "key": { "group_id": 1_i32, "added.user_id": 1_i32 }, "name": "text_welcome_lookup" },
            )
            .await;
            refused_by("mls_commits text_welcome_lookup").await;
            drop("mls_commits", "text_welcome_lookup").await;

            // With the conflicts gone, the block runs.
            assert_eq!(
                super::run_migrations(&mongo, 78).await,
                super::LATEST_REVISION
            );
            assert_has_the_s2_indexes(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Every `e2ee_removed_devices` index as listIndexes reports it, by name
    async fn removed_devices_indexes(mongo: &crate::MongoDb) -> Vec<Document> {
        let listed = mongo
            .db()
            .run_command(doc! { "listIndexes": "e2ee_removed_devices" })
            .await
            .expect("listIndexes");
        let mut indexes: Vec<Document> = listed
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .expect("a listIndexes first batch")
            .iter()
            .filter_map(|index| index.as_document().cloned())
            .collect();
        indexes.sort_by(|a, b| a.get_str("name").ok().cmp(&b.get_str("name").ok()));
        indexes
    }

    /// Multi-device D8's index, spelled out here rather than read from
    /// `e2ee_removed_devices_index()`, so a drift in the shared spec fails
    fn assert_is_the_removed_devices_index(indexes: &[Document]) {
        let names: Vec<&str> = indexes
            .iter()
            .map(|index| index.get_str("name").expect("name"))
            .collect();
        assert_eq!(names, ["_id_", "user_device"], "{indexes:?}");

        let index = &indexes[1];
        let key: Vec<(&str, &Bson)> = index
            .get_document("key")
            .expect("key")
            .iter()
            .map(|(field, order)| (field.as_str(), order))
            .collect();
        assert_eq!(
            key,
            vec![("user_id", &Bson::Int32(1)), ("device_id", &Bson::Int32(1))],
            "keyed on (user_id, device_id), in that order: {index:?}"
        );
        assert_eq!(index.get_bool("unique").ok(), Some(true), "unique: {index:?}");
    }

    /// A fresh database (init.rs) carries the removal tombstone collection
    /// and its unique index
    #[tokio::test]
    async fn init_creates_the_e2ee_removed_devices_index() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_e2ee_removed".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_is_the_removed_devices_index(&removed_devices_indexes(&mongo).await);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 77 creates the collection and its unique index on a
    /// database at 77 (after the Prot block), returns LATEST_REVISION, is a
    /// no-op when re-run, and the index then refuses a second tombstone for
    /// one (user, device)
    #[tokio::test]
    async fn revision_77_creates_the_e2ee_removed_devices_index_and_is_rerunnable() {
        let db = crate::DatabaseInfo::Test("migration_rev77_e2ee_removed".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(
                super::run_migrations(&mongo, 77).await,
                super::LATEST_REVISION
            );
            assert_is_the_removed_devices_index(&removed_devices_indexes(&mongo).await);

            let tombstones = mongo.col::<Document>("e2ee_removed_devices");
            tombstones
                .insert_one(doc! { "_id": "U:D", "user_id": "U", "device_id": "D" })
                .await
                .expect("a first tombstone");

            assert_eq!(
                super::run_migrations(&mongo, 77).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_is_the_removed_devices_index(&removed_devices_indexes(&mongo).await);
            assert!(
                tombstones
                    .insert_one(doc! { "_id": "other", "user_id": "U", "device_id": "D" })
                    .await
                    .is_err(),
                "the unique index must refuse a second tombstone for (U, D)"
            );
            assert_eq!(tombstones.count_documents(doc! {}).await.expect("count"), 1);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Every `passkeys` index as listIndexes reports it, by name
    async fn passkeys_indexes(mongo: &crate::MongoDb) -> Vec<Document> {
        let listed = mongo
            .db()
            .run_command(doc! { "listIndexes": "passkeys" })
            .await
            .expect("listIndexes");
        let mut indexes: Vec<Document> = listed
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .expect("a listIndexes first batch")
            .iter()
            .filter_map(|index| index.as_document().cloned())
            .collect();
        indexes.sort_by(|a, b| a.get_str("name").ok().cmp(&b.get_str("name").ok()));
        indexes
    }

    /// The two passkeys indexes, spelled out here rather than read from
    /// `init::passkeys_indexes()`, so a drift in the shared spec fails
    fn assert_are_the_passkeys_indexes(indexes: &[Document]) {
        let names: Vec<&str> = indexes
            .iter()
            .map(|index| index.get_str("name").expect("name"))
            .collect();
        assert_eq!(names, ["_id_", "credential_id", "user_id"], "{indexes:?}");

        let key = |index: &Document| -> Vec<(String, Bson)> {
            index
                .get_document("key")
                .expect("key")
                .iter()
                .map(|(field, order)| (field.clone(), order.clone()))
                .collect()
        };

        let credential = &indexes[1];
        assert_eq!(
            key(credential),
            vec![("credential_id".to_string(), Bson::Int32(1))],
            "{credential:?}"
        );
        assert_eq!(
            credential.get_bool("unique").ok(),
            Some(true),
            "one row per credential: {credential:?}"
        );

        let user = &indexes[2];
        assert_eq!(
            key(user),
            vec![("user_id".to_string(), Bson::Int32(1))],
            "{user:?}"
        );
        assert_ne!(
            user.get_bool("unique").ok(),
            Some(true),
            "an account may hold several passkeys: {user:?}"
        );
    }

    /// A fresh database (init.rs) carries the passkeys collection and both
    /// of its indexes
    #[tokio::test]
    async fn init_creates_the_passkeys_indexes() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_passkeys".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_are_the_passkeys_indexes(&passkeys_indexes(&mongo).await);
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The passkeys block takes a database at 77 to LATEST_REVISION, creates
    /// both indexes, is a no-op when re-run on its own, and the unique index
    /// then refuses a second row for one credential id
    #[tokio::test]
    async fn the_passkeys_migration_creates_the_indexes_and_is_rerunnable() {
        let db = crate::DatabaseInfo::Test("migration_passkeys_indexes".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // From 77: S2, the Prot tanks, S4 and the Prot store run
            // first, then the passkeys block.
            assert_eq!(
                super::run_migrations(&mongo, 77).await,
                super::LATEST_REVISION
            );
            assert_are_the_passkeys_indexes(&passkeys_indexes(&mongo).await);

            let passkeys = mongo.col::<Document>("passkeys");
            passkeys
                .insert_one(doc! { "_id": "P1", "user_id": "U", "credential_id": "C" })
                .await
                .expect("a first passkey");

            // The passkeys block and the blocks after it (S3,
            // message_expiries, then e2ee_dm_marks): a database at 82
            assert_eq!(
                super::run_migrations(&mongo, 82).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_are_the_passkeys_indexes(&passkeys_indexes(&mongo).await);

            assert!(
                passkeys
                    .insert_one(doc! { "_id": "P2", "user_id": "V", "credential_id": "C" })
                    .await
                    .is_err(),
                "the unique index must refuse a second row for credential C"
            );
            passkeys
                .insert_one(doc! { "_id": "P3", "user_id": "U", "credential_id": "D" })
                .await
                .expect("a second passkey for the same user");
            assert_eq!(passkeys.count_documents(doc! {}).await.expect("count"), 2);

            // A database already at the latest revision runs nothing
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Names of the collections in the test database, sorted.
    async fn collection_names(mongo: &crate::MongoDb) -> Vec<String> {
        let mut names = mongo
            .db()
            .list_collection_names()
            .await
            .expect("list collections");
        names.sort_unstable();
        names
    }

    /// The collections the S4 block creates, spelled out here
    const S4_COLLECTIONS: [&str; 3] = [
        "mls_history_links",
        "server_legal_holds",
        "history_wipe_leases",
    ];

    /// The S4 schema (docs/protected-channels-design.md 2.7 "S4 migration
    /// block"): `mls_history_links` carrying exactly `_id_` and
    /// `history_links_by_holder` on `{ group_id: 1, epoch: -1 }`, spelled
    /// out here rather than read from `history_links_index()` so a drift in
    /// the shared spec fails, and `server_legal_holds` and
    /// `history_wipe_leases` keyed by `_id` only.
    async fn assert_has_the_s4_schema(mongo: &crate::MongoDb) {
        let collections = collection_names(mongo).await;
        for name in S4_COLLECTIONS {
            assert!(
                collections.iter().any(|collection| collection == name),
                "{name} missing from {collections:?}"
            );
        }

        let index = named_index(mongo, "mls_history_links", "history_links_by_holder")
            .await
            .expect("mls_history_links must carry history_links_by_holder");
        // Ordered: key order and direction are part of an index's identity.
        let key: Vec<(&str, &Bson)> = index
            .get_document("key")
            .expect("key")
            .iter()
            .map(|(field, order)| (field.as_str(), order))
            .collect();
        assert_eq!(
            key,
            vec![("group_id", &Bson::Int32(1)), ("epoch", &Bson::Int32(-1))],
            "keyed on (group_id ascending, epoch descending): {index:?}"
        );
        let options: Vec<&str> = index
            .keys()
            .map(String::as_str)
            .filter(|field| !matches!(*field, "v" | "key" | "name" | "ns"))
            .collect();
        assert!(options.is_empty(), "no index options: {index:?}");

        for (collection, want) in [
            ("mls_history_links", vec!["_id_", "history_links_by_holder"]),
            ("server_legal_holds", vec!["_id_"]),
            ("history_wipe_leases", vec!["_id_"]),
        ] {
            let mut names = mongo
                .col::<Document>(collection)
                .list_index_names()
                .await
                .expect("list indexes");
            names.sort_unstable();
            assert_eq!(names, want, "{collection} indexes");
        }
    }

    /// A fresh database (init.rs) carries the three S4 collections and the
    /// history-link index.
    #[tokio::test]
    async fn init_creates_the_s4_collections_and_index() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_s4_schema".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_s4_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 80 on a database stored at 80 (S5b migrated, no S4
    /// collection present) creates the three collections and the history-link
    /// index and returns LATEST_REVISION. A second run (the stored revision
    /// unadvanced after a crash) is a no-op over them and their rows, a
    /// database stored at 79 (S2 shipped, S5b not yet migrated) runs the
    /// block too, after S5b's, and a database at LATEST_REVISION runs
    /// nothing.
    #[tokio::test]
    async fn revision_80_creates_the_s4_collections_and_index_and_is_rerunnable() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev80_s4_schema".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // The revision-80 shape, as far as S4 is concerned: an existing
            // collection beside it, and no S4 collection.
            mongo
                .db()
                .create_collection("mls_groups")
                .await
                .expect("create mls_groups");
            let before = collection_names(&mongo).await;
            for name in S4_COLLECTIONS {
                assert!(
                    !before.iter().any(|collection| collection == name),
                    "{name} must not exist before revision 80: {before:?}"
                );
            }

            assert_eq!(
                super::run_migrations(&mongo, 80).await,
                super::LATEST_REVISION
            );
            assert_has_the_s4_schema(&mongo).await;

            // Rows written after the first run survive a re-run.
            mongo
                .col::<Document>("mls_history_links")
                .insert_one(doc! { "_id": "G:1:U1", "group_id": "G", "epoch": 1_i64 })
                .await
                .expect("insert a link");
            mongo
                .col::<Document>("server_legal_holds")
                .insert_one(doc! { "_id": "S1", "set_by": "U1" })
                .await
                .expect("insert a hold");
            mongo
                .col::<Document>("history_wipe_leases")
                .insert_one(doc! { "_id": "C1", "holder": "H1" })
                .await
                .expect("insert a lease");

            // A re-run over the created collections and index succeeds.
            assert_eq!(
                super::run_migrations(&mongo, 80).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_has_the_s4_schema(&mongo).await;
            for collection in S4_COLLECTIONS {
                assert_eq!(
                    mongo
                        .col::<Document>(collection)
                        .count_documents(doc! {})
                        .await
                        .expect("count"),
                    1,
                    "{collection} rows survive a re-run"
                );
            }

            let drop_s4_index = || {
                let mongo = mongo.clone();
                async move {
                    mongo
                        .db()
                        .run_command(doc! {
                            "dropIndexes": "mls_history_links",
                            "index": "history_links_by_holder"
                        })
                        .await
                        .expect("drop the S4 index");
                }
            };

            // A database at 79 (S2 shipped) runs the block: dropped, the
            // index comes back.
            drop_s4_index().await;
            assert_eq!(
                super::run_migrations(&mongo, 79).await,
                super::LATEST_REVISION
            );
            assert_has_the_s4_schema(&mongo).await;

            // A database already at LATEST_REVISION runs nothing: with the
            // index dropped, it stays gone.
            drop_s4_index().await;
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            let mut names = mongo
                .col::<Document>("mls_history_links")
                .list_index_names()
                .await
                .expect("list indexes");
            names.sort_unstable();
            assert_eq!(names, vec!["_id_"], "mls_history_links indexes at LATEST");
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// An index that is not the S4 spec under the S4 name, or the S4 key
    /// under another name, makes revision 80 panic from its index step, so
    /// the revision is never advanced over it.
    #[tokio::test]
    async fn revision_80_refuses_a_conflicting_history_links_index() {
        use futures::FutureExt;

        let db = crate::DatabaseInfo::Test("migration_rev80_s4_conflict".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            let create = |index: Document| {
                let mongo = mongo.clone();
                async move {
                    mongo
                        .db()
                        .run_command(
                            doc! { "createIndexes": "mls_history_links", "indexes": [index] },
                        )
                        .await
                        .expect("create the conflicting index");
                }
            };
            let drop = |name: &'static str| {
                let mongo = mongo.clone();
                async move {
                    mongo
                        .db()
                        .run_command(doc! { "dropIndexes": "mls_history_links", "index": name })
                        .await
                        .expect("drop the conflicting index");
                }
            };
            let refused = || {
                let mongo = mongo.clone();
                async move {
                    let migration = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 80))
                        .catch_unwind()
                        .await;
                    let Err(payload) = migration else {
                        panic!("revision 80 must refuse a conflicting history-link index");
                    };
                    let message = payload
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| payload.downcast_ref::<&str>().copied())
                        .unwrap_or_default()
                        .to_string();
                    assert!(
                        message.starts_with(
                            "Failed to create mls_history_links history_links_by_holder index."
                        ),
                        "the panic must come from the index step: {message}"
                    );
                }
            };

            // The S4 name over the wrong direction.
            create(doc! { "key": { "group_id": 1_i32, "epoch": 1_i32 }, "name": "history_links_by_holder" })
                .await;
            refused().await;
            drop("history_links_by_holder").await;

            // The S4 key under another name.
            create(
                doc! { "key": { "group_id": 1_i32, "epoch": -1_i32 }, "name": "group_epoch_desc" },
            )
            .await;
            refused().await;
            drop("group_epoch_desc").await;

            // With the conflicts gone, the block runs.
            assert_eq!(
                super::run_migrations(&mongo, 80).await,
                super::LATEST_REVISION
            );
            assert_has_the_s4_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// One index as listIndexes reports it: name, key fields in order, and
    /// every option besides `v`, `key`, `name` and `ns`.
    type IndexSpec = (String, Vec<(String, Bson)>, Document);

    /// Every index of `collection`, sorted by name.
    async fn index_specs(mongo: &crate::MongoDb, collection: &str) -> Vec<IndexSpec> {
        let reply = mongo
            .db()
            .run_command(doc! { "listIndexes": collection })
            .await
            .expect("listIndexes");
        let mut specs: Vec<IndexSpec> = reply
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .expect("the first batch")
            .iter()
            .map(|index| {
                let index = index.as_document().expect("an index document");
                let mut options = index.clone();
                for field in ["v", "key", "name", "ns"] {
                    options.remove(field);
                }
                (
                    index.get_str("name").expect("name").to_string(),
                    index
                        .get_document("key")
                        .expect("key")
                        .iter()
                        .map(|(field, order)| (field.clone(), order.clone()))
                        .collect(),
                    options,
                )
            })
            .collect();
        specs.sort_by(|a, b| a.0.cmp(&b.0));
        specs
    }

    /// The S3 schema: `protected_channel_blobs` carrying exactly `_id_` and
    /// the six pinned indexes (the chunked reservation one since revision
    /// 87, from the same helper; the server one from revision 91's),
    /// `protected_channel_storage` keyed by `_id`
    /// only, and `protected_channel_egress` carrying `_id_` and the TTL
    /// index. Spelled out here rather than read from
    /// `create_protected_blob_indexes()` / `create_protected_egress_indexes()`,
    /// so a drift in a shared spec fails. Only `{ message_id: 1 }` (sparse),
    /// the chunked reservation index (partial on `chunked: true`) and
    /// `{ expires_at: 1 }` (expireAfterSeconds 0) carry an option.
    async fn assert_has_the_s3_schema(mongo: &crate::MongoDb) {
        let collections = collection_names(mongo).await;
        for name in [
            "protected_channel_blobs",
            "protected_channel_storage",
            "protected_channel_egress",
        ] {
            assert!(
                collections.iter().any(|collection| collection == name),
                "{name} missing from {collections:?}"
            );
        }

        let spec = |name: &str, key: &[&str], options: Document| -> IndexSpec {
            (
                name.to_string(),
                key.iter()
                    .map(|field| (field.to_string(), Bson::Int32(1)))
                    .collect(),
                options,
            )
        };
        assert_eq!(
            index_specs(mongo, "protected_channel_blobs").await,
            vec![
                spec("_id_", &["_id"], doc! {}),
                spec(
                    "protected_channel_blobs_channel_state",
                    &["channel_id", "state"],
                    doc! {}
                ),
                spec(
                    "protected_channel_blobs_channel_uploader_state",
                    &["channel_id", "uploader_user_id", "state"],
                    doc! {}
                ),
                spec(
                    "protected_channel_blobs_chunked_reserved_until",
                    &["state", "reserved_until", "_id"],
                    doc! { "partialFilterExpression": { "chunked": true } }
                ),
                spec(
                    "protected_channel_blobs_message",
                    &["message_id"],
                    doc! { "sparse": true }
                ),
                spec(
                    "protected_channel_blobs_server_uploader_state",
                    &["server_id", "uploader_user_id", "state"],
                    doc! {}
                ),
                spec(
                    "protected_channel_blobs_state_updated_id",
                    &["state", "updated_at", "_id"],
                    doc! {}
                ),
            ],
            "protected_channel_blobs indexes"
        );
        assert_eq!(
            index_specs(mongo, "protected_channel_storage").await,
            vec![spec("_id_", &["_id"], doc! {})],
            "protected_channel_storage indexes"
        );
        assert_eq!(
            index_specs(mongo, "protected_channel_egress").await,
            vec![
                spec("_id_", &["_id"], doc! {}),
                spec(
                    "protected_channel_egress_expires",
                    &["expires_at"],
                    doc! { "expireAfterSeconds": 0_i32 }
                ),
            ],
            "protected_channel_egress indexes"
        );
    }

    /// A fresh database (init.rs) carries the three S3 collections, the
    /// five blob indexes and the egress TTL index.
    #[tokio::test]
    async fn init_creates_the_s3_collections_and_indexes() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_s3_blobs".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_s3_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 83 on a database stored at 82 (no S3 collection present)
    /// creates the three collections, the five blob indexes and the egress
    /// TTL index and returns LATEST_REVISION. A second run (the stored
    /// revision unadvanced after a crash) is a no-op over them and their
    /// rows, and a database at LATEST_REVISION does not run the block: a
    /// dropped index stays gone.
    #[tokio::test]
    async fn revision_83_creates_the_s3_schema_and_is_rerunnable() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev83_s3_blobs".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(
                super::run_migrations(&mongo, 82).await,
                super::LATEST_REVISION
            );
            assert_has_the_s3_schema(&mongo).await;

            let blobs = mongo.col::<Document>("protected_channel_blobs");
            let storage = mongo.col::<Document>("protected_channel_storage");
            blobs
                .insert_many(vec![
                    doc! { "_id": "B1", "channel_id": "C1", "state": "Reserved" },
                    doc! { "_id": "B2", "channel_id": "C1", "state": "Attached", "message_id": "M1" },
                ])
                .await
                .expect("two blob rows");
            storage
                .insert_one(doc! { "_id": "C1", "used": 0_i64, "reserved": 1_i64 })
                .await
                .expect("a storage row");
            // Expires in 2100, so the TTL monitor leaves it alone.
            let egress = mongo.col::<Document>("protected_channel_egress");
            egress
                .insert_one(doc! {
                    "_id": "C1:20261128",
                    "channel_id": "C1",
                    "day": 20261128_i32,
                    "bytes": 1_i64,
                    "expires_at": crate::mongodb::bson::DateTime::from_millis(4_102_444_800_000)
                })
                .await
                .expect("an egress row");

            // Re-running over populated collections changes nothing.
            assert_eq!(
                super::run_migrations(&mongo, 83).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_has_the_s3_schema(&mongo).await;
            assert_eq!(blobs.count_documents(doc! {}).await.expect("count"), 2);
            assert_eq!(storage.count_documents(doc! {}).await.expect("count"), 1);
            assert_eq!(egress.count_documents(doc! {}).await.expect("count"), 1);

            // At LATEST_REVISION the block does not run.
            mongo
                .db()
                .run_command(doc! {
                    "dropIndexes": "protected_channel_blobs",
                    "index": "protected_channel_blobs_message"
                })
                .await
                .expect("drop a blob index");
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            assert!(!index_specs(&mongo, "protected_channel_blobs")
                .await
                .iter()
                .any(|(name, _, _)| name == "protected_channel_blobs_message"));
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The revision 88 schema (the `<= 87` block): `protected_upload_releases`
    /// carrying exactly `_id_` and the TTL index, `upload_sessions` exactly
    /// `_id_`, the path index and the two indexes the `<= 88` block adds
    /// (every caller migrates to LATEST_REVISION or builds a fresh
    /// database), and the chunked reservation index among the blob indexes
    /// (all of which `assert_has_the_s3_schema` pins). Spelled out here so a
    /// drift in a shared spec fails.
    async fn assert_has_the_revision_88_schema(mongo: &crate::MongoDb) {
        let collections = collection_names(mongo).await;
        assert!(
            collections
                .iter()
                .any(|collection| collection == "protected_upload_releases"),
            "protected_upload_releases missing from {collections:?}"
        );

        let spec = |name: &str, key: &[&str], options: Document| -> IndexSpec {
            (
                name.to_string(),
                key.iter()
                    .map(|field| (field.to_string(), Bson::Int32(1)))
                    .collect(),
                options,
            )
        };
        assert_eq!(
            index_specs(mongo, "protected_upload_releases").await,
            vec![
                spec("_id_", &["_id"], doc! {}),
                spec(
                    "protected_upload_releases_expires",
                    &["expires_at"],
                    doc! { "expireAfterSeconds": 0_i32 }
                ),
            ],
            "protected_upload_releases indexes"
        );
        assert_eq!(
            index_specs(mongo, "upload_sessions").await,
            vec![
                spec("_id_", &["_id"], doc! {}),
                spec("upload_sessions_expires_at", &["expires_at"], doc! {}),
                spec("upload_sessions_path", &["path"], doc! {}),
                spec(
                    "upload_sessions_protected_state",
                    &["state"],
                    doc! {
                        "partialFilterExpression": {
                            "kind.ProtectedChannel": { "$exists": true }
                        }
                    }
                ),
            ],
            "upload_sessions indexes"
        );
        let chunked = spec(
            "protected_channel_blobs_chunked_reserved_until",
            &["state", "reserved_until", "_id"],
            doc! { "partialFilterExpression": { "chunked": true } },
        );
        let blobs = index_specs(mongo, "protected_channel_blobs").await;
        assert!(blobs.contains(&chunked), "{blobs:?}");
    }

    /// The revision 89 schema (the `<= 88` block): `e2ee_day_counters`
    /// carrying exactly `_id_` and the TTL index, `e2ee_blobs` exactly
    /// `_id_` and the two indexes partial on `chunked: true`, and
    /// `upload_sessions` the expiry index and the state index partial on
    /// the protected-channel kind beside the path index of the `<= 87`
    /// block. Spelled out here so a drift in the shared spec fails.
    async fn assert_has_the_revision_89_schema(mongo: &crate::MongoDb) {
        let collections = collection_names(mongo).await;
        assert!(
            collections
                .iter()
                .any(|collection| collection == "e2ee_day_counters"),
            "e2ee_day_counters missing from {collections:?}"
        );

        let spec = |name: &str, key: &[&str], options: Document| -> IndexSpec {
            (
                name.to_string(),
                key.iter()
                    .map(|field| (field.to_string(), Bson::Int32(1)))
                    .collect(),
                options,
            )
        };
        assert_eq!(
            index_specs(mongo, "e2ee_day_counters").await,
            vec![
                spec("_id_", &["_id"], doc! {}),
                spec(
                    "e2ee_day_counters_expires",
                    &["expires_at"],
                    doc! { "expireAfterSeconds": 0_i32 }
                ),
            ],
            "e2ee_day_counters indexes"
        );
        assert_eq!(
            index_specs(mongo, "e2ee_blobs").await,
            vec![
                spec("_id_", &["_id"], doc! {}),
                spec(
                    "e2ee_blobs_chunked_expires_at",
                    &["expires_at", "_id"],
                    doc! { "partialFilterExpression": { "chunked": true } }
                ),
                spec(
                    "e2ee_blobs_chunked_uploader",
                    &["uploader_user_id"],
                    doc! { "partialFilterExpression": { "chunked": true } }
                ),
            ],
            "e2ee_blobs indexes"
        );
        assert_eq!(
            index_specs(mongo, "upload_sessions").await,
            vec![
                spec("_id_", &["_id"], doc! {}),
                spec("upload_sessions_expires_at", &["expires_at"], doc! {}),
                spec("upload_sessions_path", &["path"], doc! {}),
                spec(
                    "upload_sessions_protected_state",
                    &["state"],
                    doc! {
                        "partialFilterExpression": {
                            "kind.ProtectedChannel": { "$exists": true }
                        }
                    }
                ),
            ],
            "upload_sessions indexes"
        );
    }

    /// Revision 89 (the `<= 88` block) on a database stored at 88 creates
    /// the day counters' collection and TTL index, the two chunked indexes
    /// on e2ee_blobs and the two reaper indexes on upload_sessions (beside
    /// the path index, which the helper of the `<= 87` block builds here as
    /// init.rs or that block did on a real database), and returns
    /// LATEST_REVISION. A second run (the stored revision unadvanced after a
    /// crash) is a no-op over them and their rows; from 87 the two blocks
    /// agree on the upload_sessions indexes; and a database at
    /// LATEST_REVISION does not run the block: dropped indexes stay gone.
    #[tokio::test]
    async fn revision_89_indexes_and_ttl() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev89_retention".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // A database at 88 already carries the path index.
            super::create_upload_session_indexes(&mongo.db())
                .await
                .expect("the path index");

            assert_eq!(
                super::run_migrations(&mongo, 88).await,
                super::LATEST_REVISION
            );
            assert_has_the_revision_89_schema(&mongo).await;

            // Expires in 2100, so the TTL monitor leaves it alone.
            let counters = mongo.col::<Document>("e2ee_day_counters");
            counters
                .insert_one(doc! {
                    "_id": "fleet:20261213",
                    "scope": "Fleet",
                    "day": 20261213_i32,
                    "bytes": 1_i64,
                    "expires_at": crate::mongodb::bson::DateTime::from_millis(4_102_444_800_000)
                })
                .await
                .expect("a counter row");
            let blobs = mongo.col::<Document>("e2ee_blobs");
            blobs
                .insert_many(vec![
                    doc! { "_id": "B1", "uploader_user_id": "U1", "size": 1_i64 },
                    doc! {
                        "_id": "B2",
                        "uploader_user_id": "U1",
                        "size": 2_i64,
                        "chunked": true,
                        "expires_at": 4_102_444_800_000_i64
                    },
                ])
                .await
                .expect("two blob rows");
            let sessions = mongo.col::<Document>("upload_sessions");
            sessions
                .insert_one(doc! { "_id": "S1", "path": "e2ee_chunked/S1" })
                .await
                .expect("a session row");

            // Re-running over populated collections changes nothing.
            assert_eq!(
                super::run_migrations(&mongo, 88).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_has_the_revision_89_schema(&mongo).await;
            assert_eq!(counters.count_documents(doc! {}).await.expect("count"), 1);
            assert_eq!(blobs.count_documents(doc! {}).await.expect("count"), 2);
            assert_eq!(sessions.count_documents(doc! {}).await.expect("count"), 1);

            // From 87, block 87 and this block build one set of indexes.
            assert_eq!(
                super::run_migrations(&mongo, 87).await,
                super::LATEST_REVISION
            );
            assert_has_the_revision_88_schema(&mongo).await;
            assert_has_the_revision_89_schema(&mongo).await;

            // At LATEST_REVISION the block does not run.
            let dropped = [
                ("e2ee_day_counters", "e2ee_day_counters_expires"),
                ("e2ee_blobs", "e2ee_blobs_chunked_expires_at"),
                ("e2ee_blobs", "e2ee_blobs_chunked_uploader"),
                ("upload_sessions", "upload_sessions_expires_at"),
                ("upload_sessions", "upload_sessions_protected_state"),
            ];
            for (collection, index) in dropped {
                mongo
                    .db()
                    .run_command(doc! { "dropIndexes": collection, "index": index })
                    .await
                    .expect("drop an index");
            }
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            for (collection, index) in dropped {
                assert!(
                    !index_specs(&mongo, collection)
                        .await
                        .iter()
                        .any(|(name, _, _)| name == index),
                    "{collection} {index}"
                );
            }
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Fresh databases skip the migrations, so init.rs must build the
    /// revision 89 schema too: the day counters' collection and the shared
    /// index helper.
    #[test]
    fn init_builds_the_revision_89_schema() {
        let init = include_str!("init.rs");
        for needle in [
            "E2EE_DAY_COUNTERS_COLLECTION",
            "create_e2ee_retention_indexes(&db)",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The revision 91 schema (the `<= 90` block): the six Sloga TV
    /// collections, each carrying exactly `_id_` and its own indexes.
    /// Spelled out here so a drift in the shared spec fails.
    async fn assert_has_the_revision_91_schema(mongo: &crate::MongoDb) {
        let collections = collection_names(mongo).await;
        let spec = |name: &str, field: &str, options: Document| -> IndexSpec {
            (
                name.to_string(),
                vec![(field.to_string(), Bson::Int32(1))],
                options,
            )
        };
        let unique = || doc! { "unique": true };
        let ttl = || doc! { "expireAfterSeconds": 0_i32 };
        for (collection, indexes) in [
            (
                "tv_servers",
                vec![
                    spec("_id_", "_id", doc! {}),
                    spec("tv_servers_credential_unique", "credential_hash", unique()),
                    spec("tv_servers_label_unique", "label", unique()),
                    spec("tv_servers_owner", "owner_id", doc! {}),
                ],
            ),
            (
                "tv_shares",
                vec![
                    spec("_id_", "_id", doc! {}),
                    spec("tv_shares_server", "_id.server", doc! {}),
                    spec("tv_shares_user", "_id.user", doc! {}),
                ],
            ),
            (
                "tv_requests",
                vec![
                    spec("_id_", "_id", doc! {}),
                    spec("tv_requests_server", "server_id", doc! {}),
                    spec("tv_requests_ttl", "ttl_at", ttl()),
                ],
            ),
            (
                "tv_pairings",
                vec![
                    spec("_id_", "_id", doc! {}),
                    spec("tv_pairings_code_unique", "code_hash", unique()),
                    spec("tv_pairings_ttl", "ttl_at", ttl()),
                ],
            ),
            (
                "tv_devices",
                vec![
                    spec("_id_", "_id", doc! {}),
                    spec(
                        "tv_devices_credential_unique",
                        "credential_hash",
                        doc! {
                            "unique": true,
                            "partialFilterExpression": {
                                "credential_hash": { "$type": "string" }
                            }
                        },
                    ),
                    spec(
                        "tv_devices_session_unique",
                        "session_id",
                        doc! {
                            "unique": true,
                            "partialFilterExpression": {
                                "session_id": { "$type": "string" }
                            }
                        },
                    ),
                    spec("tv_devices_user", "user_id", doc! {}),
                ],
            ),
            (
                "tv_certificates",
                vec![
                    spec("_id_", "_id", doc! {}),
                    spec("tv_certificates_counted", "counted_at", doc! {}),
                ],
            ),
        ] {
            assert!(
                collections.iter().any(|name| name == collection),
                "{collection} missing from {collections:?}"
            );
            assert_eq!(
                index_specs(mongo, collection).await,
                indexes,
                "{collection} indexes"
            );
        }
    }

    /// Revision 91 (the `<= 90` block) on a database stored at 90 creates
    /// the six Sloga TV collections and their indexes, and returns
    /// LATEST_REVISION. The unique indexes refuse a second row with the
    /// same value and allow any number of devices without one. A second run
    /// (the stored revision unadvanced after a crash) is a no-op over the
    /// indexes and the rows; an older database runs the block too; and a
    /// database at LATEST_REVISION does not: dropped indexes stay gone.
    #[tokio::test]
    async fn revision_91_creates_the_tv_schema_and_is_rerunnable() {
        use futures::TryStreamExt;

        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev91_tv".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(
                super::run_migrations(&mongo, 90).await,
                super::LATEST_REVISION
            );
            assert_has_the_revision_91_schema(&mongo).await;

            // Expires in 2100, so the TTL monitor leaves it alone.
            let ttl_at = crate::mongodb::bson::DateTime::from_millis(4_102_444_800_000);
            let rows = [
                (
                    "tv_servers",
                    vec![
                        doc! { "_id": "S1", "label": "l1", "credential_hash": "h1", "owner_id": "U1" },
                    ],
                ),
                (
                    "tv_shares",
                    vec![doc! { "_id": { "server": "S1", "user": "U2" }, "state": "pending" }],
                ),
                (
                    "tv_requests",
                    vec![doc! { "_id": "R1", "server_id": "S1", "ttl_at": ttl_at }],
                ),
                (
                    "tv_pairings",
                    vec![doc! { "_id": "P1", "code_hash": "c1", "ttl_at": ttl_at }],
                ),
                (
                    "tv_devices",
                    vec![
                        doc! { "_id": "D1", "user_id": "U1", "credential_hash": "h1" },
                        doc! { "_id": "D2", "user_id": "U1", "credential_hash": "h2", "session_id": Bson::Null },
                        doc! { "_id": "D3", "user_id": "U1", "session_id": "s1" },
                        doc! { "_id": "D4", "user_id": "U1", "session_id": "s2", "credential_hash": Bson::Null },
                    ],
                ),
                (
                    "tv_certificates",
                    vec![doc! { "_id": "S1", "counted_at": Bson::Null }],
                ),
            ];
            for (collection, documents) in &rows {
                mongo
                    .col::<Document>(collection)
                    .insert_many(documents.clone())
                    .await
                    .unwrap_or_else(|error| panic!("the {collection} rows: {error}"));
            }
            for (collection, duplicate) in [
                (
                    "tv_servers",
                    doc! { "_id": "S2", "label": "l1", "credential_hash": "h2" },
                ),
                (
                    "tv_servers",
                    doc! { "_id": "S2", "label": "l2", "credential_hash": "h1" },
                ),
                ("tv_pairings", doc! { "_id": "P2", "code_hash": "c1" }),
                ("tv_devices", doc! { "_id": "D5", "credential_hash": "h1" }),
                ("tv_devices", doc! { "_id": "D5", "session_id": "s1" }),
            ] {
                let error = mongo
                    .col::<Document>(collection)
                    .insert_one(duplicate.clone())
                    .await
                    .expect_err("a duplicate must be refused");
                assert!(
                    error.to_string().contains("E11000"),
                    "{collection} {duplicate}: {error}"
                );
            }

            // Re-running over populated collections changes nothing, from 90
            // and from an older revision.
            for stored in [90, 87] {
                assert_eq!(
                    super::run_migrations(&mongo, stored).await,
                    super::LATEST_REVISION,
                    "stored at {stored}"
                );
                assert_has_the_revision_91_schema(&mongo).await;
                for (collection, documents) in &rows {
                    let kept: Vec<Document> = mongo
                        .col::<Document>(collection)
                        .find(doc! {})
                        .sort(doc! { "_id": 1_i32 })
                        .await
                        .expect("find")
                        .try_collect()
                        .await
                        .expect("collect");
                    assert_eq!(&kept, documents, "{collection} stored at {stored}");
                }
            }

            // At LATEST_REVISION the block does not run.
            for collection in super::TV_COLLECTIONS {
                mongo
                    .db()
                    .run_command(doc! { "dropIndexes": collection, "index": "*" })
                    .await
                    .expect("drop the indexes");
            }
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            for collection in super::TV_COLLECTIONS {
                assert_eq!(
                    index_specs(&mongo, collection).await.len(),
                    1,
                    "{collection} keeps only _id_"
                );
            }
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The Protected server schema: the six new collections, each with
    /// exactly `_id_` and its own indexes, and the five new indexes on older
    /// collections. Spelled out here so a drift in the shared spec fails.
    async fn assert_has_the_revision_92_schema(mongo: &crate::MongoDb) {
        let collections = collection_names(mongo).await;
        for name in super::PROTECTED_SERVER_COLLECTIONS {
            assert!(
                collections.iter().any(|collection| collection == name),
                "{name} missing from {collections:?}"
            );
        }
        assert_has_the_protected_server_indexes(mongo).await;
        for name in ["server_protections", "protected_server_storage"] {
            assert_eq!(index_specs(mongo, name).await.len(), 1, "{name}: only _id_");
        }
    }

    /// Every index `create_protected_server_indexes` builds
    async fn assert_has_the_protected_server_indexes(mongo: &crate::MongoDb) {
        let spec = |name: &str, key: &[&str], options: Document| -> IndexSpec {
            (
                name.to_string(),
                key.iter()
                    .map(|field| (field.to_string(), Bson::Int32(1)))
                    .collect(),
                options,
            )
        };
        let ttl = |seconds: i32| doc! { "expireAfterSeconds": seconds };
        for (collection, indexes) in [
            (
                "server_slots",
                vec![
                    spec("_id_", &["_id"], doc! {}),
                    spec("server_slots_server", &["server_id"], doc! {}),
                    spec("server_slots_user", &["user_id"], doc! {}),
                ],
            ),
            (
                "channel_reservations",
                vec![
                    spec("_id_", &["_id"], doc! {}),
                    spec("channel_reservations_expires", &["expires_at"], ttl(0)),
                    spec("channel_reservations_server", &["server_id"], doc! {}),
                ],
            ),
            (
                "server_seat_requests",
                vec![
                    spec("_id_", &["_id"], doc! {}),
                    // Thirty days
                    spec("server_seat_requests_expires", &["at"], ttl(2_592_000)),
                    spec("server_seat_requests_server", &["server_id"], doc! {}),
                    spec("server_seat_requests_user", &["user_id"], doc! {}),
                ],
            ),
            (
                "protected_server_egress",
                vec![
                    spec("_id_", &["_id"], doc! {}),
                    spec("protected_server_egress_expires", &["expires_at"], ttl(0)),
                    spec("protected_server_egress_server", &["server_id"], doc! {}),
                ],
            ),
        ] {
            assert_eq!(
                index_specs(mongo, collection).await,
                indexes,
                "{collection} indexes"
            );
        }
        for (collection, index) in [
            (
                "protected_channel_blobs",
                spec(
                    "protected_channel_blobs_server_uploader_state",
                    &["server_id", "uploader_user_id", "state"],
                    doc! {},
                ),
            ),
            ("channels", spec("channels_server", &["server"], doc! {})),
            (
                "channel_entitlements",
                spec("channel_entitlements_server", &["server_id"], doc! {}),
            ),
            (
                "e2ee_queue",
                spec(
                    "recipient_scope",
                    &["recipient_user_id", "recipient_device_id", "scope"],
                    doc! {},
                ),
            ),
            (
                "servers",
                spec(
                    "servers_protected",
                    &["protected_mode", "_id"],
                    doc! { "partialFilterExpression": { "protected_mode": true } },
                ),
            ),
            (
                "ratelimit_events",
                spec(
                    "ratelimit_events_expires",
                    &["expires_at"],
                    doc! {
                        "expireAfterSeconds": 0_i32,
                        "partialFilterExpression": { "expires_at": { "$exists": true } }
                    },
                ),
            ),
        ] {
            let held = index_specs(mongo, collection).await;
            assert!(held.contains(&index), "{collection}: {index:?} in {held:?}");
        }
    }

    /// Revision 92 (the `<= 91` block) on a database stored at 91 creates the
    /// Protected server schema and is a no-op when run again. At
    /// LATEST_REVISION the block does not run, but a dropped index is built
    /// again, on the new collections and on the six older ones: a database
    /// that passed the revision without them still gets its expiry indexes.
    /// Control: without the call at the end of `run_migrations` the last
    /// check fails; without the block the first one does (the two
    /// collections that have no index of their own are missing).
    #[tokio::test]
    async fn revision_92_creates_the_protected_server_schema_and_every_start_keeps_its_indexes() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev92_servers".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(
                super::run_migrations(&mongo, 91).await,
                super::LATEST_REVISION
            );
            assert_has_the_revision_92_schema(&mongo).await;

            // Re-running over a populated collection changes nothing.
            let slot = doc! { "_id": "S1:U1", "server_id": "S1", "user_id": "U1" };
            mongo
                .col::<Document>("server_slots")
                .insert_one(&slot)
                .await
                .expect("a slot");
            for stored in [91, 88] {
                assert_eq!(
                    super::run_migrations(&mongo, stored).await,
                    super::LATEST_REVISION,
                    "stored at {stored}"
                );
                assert_has_the_revision_92_schema(&mongo).await;
            }
            let kept = mongo
                .col::<Document>("server_slots")
                .find_one(doc! {})
                .await
                .expect("find");
            assert_eq!(kept, Some(slot));

            for collection in super::PROTECTED_SERVER_COLLECTIONS {
                mongo
                    .db()
                    .run_command(doc! { "dropIndexes": collection, "index": "*" })
                    .await
                    .expect("drop the indexes");
            }
            // Of the older collections only the ones this helper built
            for (collection, index) in [
                (
                    "protected_channel_blobs",
                    "protected_channel_blobs_server_uploader_state",
                ),
                ("channels", "channels_server"),
                ("channel_entitlements", "channel_entitlements_server"),
                ("e2ee_queue", "recipient_scope"),
                ("servers", "servers_protected"),
                ("ratelimit_events", "ratelimit_events_expires"),
            ] {
                mongo
                    .db()
                    .run_command(doc! { "dropIndexes": collection, "index": index })
                    .await
                    .expect("drop the index");
                let left = index_specs(&mongo, collection).await;
                assert!(left.iter().all(|spec| spec.0 != index), "{collection}");
            }
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            assert_has_the_protected_server_indexes(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// An index with the key and the options of one of ours under another
    /// name does its work: the revision block and every start accept it and
    /// build no second one. One with the same key and another expiry is a
    /// failure. The start goes on after it, having built the others; the
    /// block refuses, and its revision is run again.
    /// Controls: without the comparison the first start panics on
    /// `server_1`; with it ignoring the options the block accepts the wrong
    /// expiry; with the panic at every start the third one stops.
    #[tokio::test]
    async fn an_index_that_is_there_under_another_name_stops_nothing() {
        use futures::FutureExt;

        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev92_other_names".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };
            let create = |collection: &'static str, index: Document| {
                let mongo = mongo.clone();
                async move {
                    mongo
                        .db()
                        .run_command(doc! { "createIndexes": collection, "indexes": [index] })
                        .await
                        .expect("create an index");
                }
            };
            let names = |collection: &'static str| {
                let mongo = mongo.clone();
                async move {
                    index_specs(&mongo, collection)
                        .await
                        .into_iter()
                        .map(|(name, _, _)| name)
                        .collect::<Vec<_>>()
                }
            };

            // The name MongoDB gives by itself; also a number of another
            // width in the key and in the expiry
            let by_server = doc! { "key": { "server": 1_i32 }, "name": "server_1" };
            create("channels", by_server).await;
            create(
                "server_seat_requests",
                doc! {
                    "key": { "at": 1.0_f64 },
                    "name": "at_1",
                    "expireAfterSeconds": 2_592_000_i64
                },
            )
            .await;
            for stored in [91, super::LATEST_REVISION] {
                assert_eq!(
                    super::run_migrations(&mongo, stored).await,
                    super::LATEST_REVISION,
                    "stored at {stored}"
                );
                assert_eq!(names("channels").await, ["_id_", "server_1"]);
                assert_eq!(
                    names("server_seat_requests").await,
                    [
                        "_id_",
                        "at_1",
                        "server_seat_requests_server",
                        "server_seat_requests_user"
                    ]
                );
            }

            // Another expiry on the key of one of ours
            mongo
                .db()
                .run_command(doc! { "dropIndexes": "channel_reservations", "index": "*" })
                .await
                .expect("drop the indexes");
            mongo
                .db()
                .run_command(doc! { "dropIndexes": "server_slots", "index": "*" })
                .await
                .expect("drop the indexes");
            create(
                "channel_reservations",
                doc! {
                    "key": { "expires_at": 1_i32 },
                    "name": "expires_at_1",
                    "expireAfterSeconds": 60_i32
                },
            )
            .await;
            let refused = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 91))
                .catch_unwind()
                .await;
            assert!(refused.is_err(), "the block must refuse another expiry");
            // The block built the others before it refused; the start must too
            mongo
                .db()
                .run_command(doc! { "dropIndexes": "server_slots", "index": "*" })
                .await
                .expect("drop the indexes");
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION,
                "a start goes on"
            );
            assert_eq!(
                names("channel_reservations").await,
                ["_id_", "channel_reservations_server", "expires_at_1"]
            );
            assert_eq!(
                names("server_slots").await,
                ["_id_", "server_slots_server", "server_slots_user"]
            );
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Fresh databases skip the migrations, so init.rs must build the
    /// Protected server schema too.
    /// Control: without either line in init.rs this fails.
    #[tokio::test]
    async fn init_creates_the_revision_92_schema() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_rev92_servers".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_revision_92_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Fresh databases skip the migrations, so init.rs must build the
    /// revision 91 schema too, through the shared list and helper.
    #[test]
    fn init_builds_the_revision_91_schema() {
        let init = include_str!("init.rs");
        for needle in ["in TV_COLLECTIONS", "create_tv_indexes(&db)"] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The same parity, proven on a real database built by init.rs.
    #[tokio::test]
    async fn init_creates_the_revision_91_schema() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_rev91_tv".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_revision_91_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// A same-named pairing index without the TTL makes revision 91 panic
    /// from its index step and leaves the stored revision at 90. With the
    /// conflict gone, the next start runs the block and advances it.
    #[tokio::test]
    async fn revision_91_refuses_a_conflicting_tv_index() {
        use futures::FutureExt;

        let db = crate::DatabaseInfo::Test("migration_rev91_tv_conflict".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            let migrations = mongo.col::<Document>("migrations");
            migrations
                .insert_one(doc! { "_id": 0_i32, "revision": 90_i32 })
                .await
                .expect("the stored revision");
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "tv_pairings",
                    "indexes": [
                        { "key": { "ttl_at": 1_i32 }, "name": "tv_pairings_ttl" }
                    ]
                })
                .await
                .expect("create the conflicting index");

            let migration = std::panic::AssertUnwindSafe(super::migrate_database(&mongo))
                .catch_unwind()
                .await;
            let Err(payload) = migration else {
                panic!("revision 91 must refuse a conflicting index");
            };
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or_default()
                .to_string();
            assert!(
                message.starts_with("Failed to create Sloga TV indexes."),
                "the panic must come from the index step: {message}"
            );
            assert_eq!(
                migrations.find_one(doc! {}).await.expect("find"),
                Some(doc! { "_id": 0_i32, "revision": 90_i32 }),
                "the stored revision must not advance"
            );

            mongo
                .db()
                .run_command(doc! { "dropIndexes": "tv_pairings", "index": "tv_pairings_ttl" })
                .await
                .expect("drop the conflicting index");
            super::migrate_database(&mongo).await;
            assert_eq!(
                migrations.find_one(doc! {}).await.expect("find"),
                Some(doc! { "_id": 0_i32, "revision": super::LATEST_REVISION })
            );
            assert_has_the_revision_91_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 88 (the `<= 87` block) on a database stored at 87 creates
    /// the release counters' collection and TTL index, the chunked
    /// reservation index and the session path index, and returns
    /// LATEST_REVISION. A second run (the stored revision unadvanced after a
    /// crash) is a no-op over them and their rows; from 82 the S3 block and
    /// this one agree on the blob indexes; and a database at LATEST_REVISION
    /// does not run the block: dropped indexes stay gone.
    #[tokio::test]
    async fn revision_88_indexes_and_ttl() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev88_chunked".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(
                super::run_migrations(&mongo, 87).await,
                super::LATEST_REVISION
            );
            assert_has_the_revision_88_schema(&mongo).await;

            // Expires in 2100, so the TTL monitor leaves it alone.
            let releases = mongo.col::<Document>("protected_upload_releases");
            releases
                .insert_one(doc! {
                    "_id": "r:2:C1:2:U1:20261128",
                    "channel_id": "C1",
                    "user_id": "U1",
                    "day": 20261128_i32,
                    "bytes": 1_i64,
                    "expires_at": crate::mongodb::bson::DateTime::from_millis(4_102_444_800_000)
                })
                .await
                .expect("a release row");
            let sessions = mongo.col::<Document>("upload_sessions");
            sessions
                .insert_one(doc! { "_id": "S1", "path": "e2ee_chunked/S1" })
                .await
                .expect("a session row");

            // Re-running over populated collections changes nothing.
            assert_eq!(
                super::run_migrations(&mongo, 87).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_has_the_revision_88_schema(&mongo).await;
            assert_eq!(releases.count_documents(doc! {}).await.expect("count"), 1);
            assert_eq!(sessions.count_documents(doc! {}).await.expect("count"), 1);

            // From 82, block 83 and this block build one set of blob indexes.
            assert_eq!(
                super::run_migrations(&mongo, 82).await,
                super::LATEST_REVISION
            );
            assert_has_the_s3_schema(&mongo).await;
            assert_has_the_revision_88_schema(&mongo).await;

            // At LATEST_REVISION the block does not run.
            let dropped = [
                (
                    "protected_upload_releases",
                    "protected_upload_releases_expires",
                ),
                ("upload_sessions", "upload_sessions_path"),
                (
                    "protected_channel_blobs",
                    "protected_channel_blobs_chunked_reserved_until",
                ),
            ];
            for (collection, index) in dropped {
                mongo
                    .db()
                    .run_command(doc! { "dropIndexes": collection, "index": index })
                    .await
                    .expect("drop an index");
            }
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            for (collection, index) in dropped {
                assert!(
                    !index_specs(&mongo, collection)
                        .await
                        .iter()
                        .any(|(name, _, _)| name == index),
                    "{collection} {index}"
                );
            }
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Fresh databases skip the migrations, so init.rs must build the
    /// revision 88 schema too. The chunked reservation index comes with the
    /// S3 blob helper init.rs already calls; the release counters'
    /// collection and TTL index and the session path index need their own
    /// calls there.
    #[test]
    fn init_builds_the_revision_88_schema() {
        let init = include_str!("init.rs");
        for needle in [
            "PROTECTED_UPLOAD_RELEASES_COLLECTION",
            "create_protected_blob_indexes(&db)",
            "create_protected_upload_release_indexes(&db)",
            "create_upload_session_indexes(&db)",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The same parity, proven on a real database: a fresh database built by
    /// init.rs (`create_database`, which never runs the migrations) carries
    /// the schema revision 88 builds, so a drift in what init.rs calls, or
    /// in a helper's spec, fails here and not only in the source.
    #[tokio::test]
    async fn init_creates_the_revision_88_schema() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_rev88_chunked".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_revision_88_schema(&mongo).await;
            assert_has_the_revision_89_schema(&mongo).await;
            assert_has_the_s3_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// A same-named blob index with another spec makes revision 83 panic
    /// from its index step, so the revision is never advanced over an index
    /// that is not the S3 one.
    #[tokio::test]
    async fn revision_83_refuses_a_conflicting_blob_index() {
        use futures::FutureExt;

        let db = crate::DatabaseInfo::Test("migration_rev83_s3_conflict".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // The S3 name without `sparse`.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "protected_channel_blobs",
                    "indexes": [
                        { "key": { "message_id": 1_i32 }, "name": "protected_channel_blobs_message" }
                    ]
                })
                .await
                .expect("create the conflicting index");

            let migration = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 83))
                .catch_unwind()
                .await;
            let Err(payload) = migration else {
                panic!("revision 83 must refuse a conflicting blob index");
            };
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or_default()
                .to_string();
            assert!(
                message.starts_with("Failed to create protected channel blob indexes."),
                "the panic must come from the index step: {message}"
            );

            // With the conflict gone, the block runs.
            mongo
                .db()
                .run_command(doc! {
                    "dropIndexes": "protected_channel_blobs",
                    "index": "protected_channel_blobs_message"
                })
                .await
                .expect("drop the conflicting index");
            assert_eq!(
                super::run_migrations(&mongo, 83).await,
                super::LATEST_REVISION
            );
            assert_has_the_s3_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The same for the egress index: the S3 name on `expires_at` without
    /// the TTL makes revision 83 panic from the egress index step, because
    /// day counters that never expire are not the S3 collection.
    #[tokio::test]
    async fn revision_83_refuses_a_conflicting_egress_index() {
        use futures::FutureExt;

        let db = crate::DatabaseInfo::Test("migration_rev83_s3_egress".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // The S3 name without `expireAfterSeconds`.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "protected_channel_egress",
                    "indexes": [
                        { "key": { "expires_at": 1_i32 }, "name": "protected_channel_egress_expires" }
                    ]
                })
                .await
                .expect("create the conflicting index");

            let migration = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 83))
                .catch_unwind()
                .await;
            let Err(payload) = migration else {
                panic!("revision 83 must refuse a conflicting egress index");
            };
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or_default()
                .to_string();
            assert!(
                message.starts_with("Failed to create protected channel egress indexes."),
                "the panic must come from the egress index step: {message}"
            );

            // With the conflict gone, the block runs.
            mongo
                .db()
                .run_command(doc! {
                    "dropIndexes": "protected_channel_egress",
                    "index": "protected_channel_egress_expires"
                })
                .await
                .expect("drop the conflicting index");
            assert_eq!(
                super::run_migrations(&mongo, 83).await,
                super::LATEST_REVISION
            );
            assert_has_the_s3_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The two guest indexes on `users`, spelled out here rather than read
    /// from `create_guest_indexes()`, so a drift in the shared spec fails:
    /// each is one ascending key whose only option is `sparse`.
    async fn assert_has_the_guest_indexes(mongo: &crate::MongoDb) {
        let ascending = Bson::Int32(1);
        for (name, path) in [
            ("guest_expires_at", "guest.expires_at"),
            ("guest_server", "guest.server"),
        ] {
            let index = named_index(mongo, "users", name)
                .await
                .unwrap_or_else(|| panic!("users must carry {name}"));
            let key: Vec<(&str, &Bson)> = index
                .get_document("key")
                .expect("key")
                .iter()
                .map(|(field, order)| (field.as_str(), order))
                .collect();
            assert_eq!(key, vec![(path, &ascending)], "the key of {name}");
            let mut options = index.clone();
            for known in ["v", "key", "name", "ns"] {
                options.remove(known);
            }
            assert_eq!(options, doc! { "sparse": true }, "the options of {name}");
        }
    }

    /// A fresh database (init.rs) carries both guest indexes on `users`.
    #[tokio::test]
    async fn init_creates_the_guest_indexes() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_init_guests".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_guest_indexes(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Revision 86 on a database stored at 86 creates both guest indexes and
    /// returns LATEST_REVISION. A second run (the stored revision unadvanced
    /// after a crash) is a no-op over them and over the user documents. A
    /// database stored anywhere from 83 to 86 runs the block, and a database
    /// at LATEST_REVISION does not: a dropped index stays gone.
    #[tokio::test]
    async fn revision_86_creates_the_guest_indexes_and_is_rerunnable() {
        // Named by hand for the same 63-character reason as above.
        let db = crate::DatabaseInfo::Test("migration_rev86_guests".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(
                super::run_migrations(&mongo, 86).await,
                super::LATEST_REVISION
            );
            assert_has_the_guest_indexes(&mongo).await;

            let users = mongo.col::<Document>("users");
            let guest = doc! {
                "_id": "G1",
                "username": "guest",
                "guest": { "expires_at": "2026-12-11T00:00:00.000Z", "server": "S1" }
            };
            let member = doc! { "_id": "U1", "username": "member" };
            users
                .insert_many(vec![guest.clone(), member.clone()])
                .await
                .expect("two user rows");

            // Re-running over a populated collection changes nothing.
            assert_eq!(
                super::run_migrations(&mongo, 86).await,
                super::LATEST_REVISION,
                "a re-run"
            );
            assert_has_the_guest_indexes(&mongo).await;
            assert_eq!(users.count_documents(doc! {}).await.expect("count"), 2);
            assert_eq!(
                users.find_one(doc! { "_id": "G1" }).await.expect("find"),
                Some(guest)
            );
            assert_eq!(
                users.find_one(doc! { "_id": "U1" }).await.expect("find"),
                Some(member)
            );

            // Every stored revision below LATEST_REVISION runs the block.
            for stored in 83..=86 {
                mongo
                    .db()
                    .run_command(doc! { "dropIndexes": "users", "index": "guest_server" })
                    .await
                    .expect("drop a guest index");
                assert_eq!(
                    super::run_migrations(&mongo, stored).await,
                    super::LATEST_REVISION,
                    "stored at {stored}"
                );
                assert_has_the_guest_indexes(&mongo).await;
            }

            // At LATEST_REVISION the block does not run.
            mongo
                .db()
                .run_command(doc! { "dropIndexes": "users", "index": "guest_server" })
                .await
                .expect("drop a guest index");
            assert_eq!(
                super::run_migrations(&mongo, super::LATEST_REVISION).await,
                super::LATEST_REVISION
            );
            assert!(named_index(&mongo, "users", "guest_server")
                .await
                .is_none());
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// A same-named index that is not sparse makes revision 86 panic from
    /// its index step, so the revision is never advanced over an index that
    /// would hold every user.
    #[tokio::test]
    async fn revision_86_refuses_a_conflicting_guest_index() {
        use futures::FutureExt;

        let db = crate::DatabaseInfo::Test("migration_rev86_guest_conflict".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // The guest name without `sparse`.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "users",
                    "indexes": [
                        { "key": { "guest.server": 1_i32 }, "name": "guest_server" }
                    ]
                })
                .await
                .expect("create the conflicting index");

            let migration = std::panic::AssertUnwindSafe(super::run_migrations(&mongo, 86))
                .catch_unwind()
                .await;
            let Err(payload) = migration else {
                panic!("revision 86 must refuse a conflicting guest index");
            };
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or_default()
                .to_string();
            assert!(
                message.starts_with("Failed to create guest indexes."),
                "the panic must come from the index step: {message}"
            );

            // With the conflict gone, the block runs.
            mongo
                .db()
                .run_command(doc! { "dropIndexes": "users", "index": "guest_server" })
                .await
                .expect("drop the conflicting index");
            assert_eq!(
                super::run_migrations(&mongo, 86).await,
                super::LATEST_REVISION
            );
            assert_has_the_guest_indexes(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }
}

#[cfg(test)]
mod payments_migration_tests {
    use super::*;

    const SOURCE: &str = include_str!("scripts.rs");
    const INIT: &str = include_str!("init.rs");
    const OPEN: char = '\u{7b}';
    const CLOSE: char = '\u{7d}';

    /// Everything above the first test module: the shipping source.
    fn shipping(source: &'static str) -> &'static str {
        let end = source.find("#[cfg(test)]").unwrap_or(source.len());
        &source[..end]
    }

    /// The revision 74 block of `run_migrations`, brace to brace.
    fn payments_block() -> &'static str {
        let needle = format!("if revision <= 74 {OPEN}");
        let text = shipping(SOURCE);
        let at = text.find(&needle).expect("the revision 74 migration block");
        let open = at + needle.len() - 1;
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces in the revision 74 block");
    }

    /// The seed's `_id` width rests on this: bson 2 writes a `u32` field as
    /// Int64 through both serde paths (`to_document`, and the raw
    /// serializer a typed `insert_one` uses), while `Bson::from(u32)`, which
    /// `doc!` calls, gives Int32. A bson upgrade that changes either fires
    /// here.
    #[test]
    fn a_u32_field_serializes_as_int64() {
        #[derive(Serialize)]
        struct Row {
            #[serde(rename = "_id")]
            number: u32,
        }

        let row = Row { number: 7 };
        assert_eq!(
            to_document(&row).expect("to_document").get("_id"),
            Some(&Bson::Int64(7))
        );
        assert_eq!(
            bson::to_raw_document_buf(&row)
                .expect("to_raw_document_buf")
                .to_document()
                .expect("to_document")
                .get("_id"),
            Some(&Bson::Int64(7))
        );
        assert_eq!(Bson::from(7_u32), Bson::Int32(7));
    }

    #[test]
    fn the_payments_block_runs_the_shared_helpers() {
        let block = payments_block();
        for needle in [
            "PAYMENT_COLLECTIONS",
            "create_payment_indexes(",
            "seed_cipher_numbers_table(",
        ] {
            assert!(
                block.contains(needle),
                "the revision 74 block must call {needle}"
            );
        }
    }

    /// Fresh databases skip the migrations, so init.rs must build the same
    /// schema through the same helpers.
    #[test]
    fn init_builds_the_payments_schema_through_the_shared_helpers() {
        let init = shipping(INIT);
        for needle in [
            "PAYMENT_COLLECTIONS",
            "create_payment_indexes(",
            "seed_cipher_numbers_table(",
        ] {
            assert!(init.contains(needle), "init.rs must call {needle}");
        }
    }

    /// The seed is one unordered insert_many of new rows, so it can never
    /// write to a row that already exists, and one existing row does not
    /// stop the rest from being inserted. The duplicate-key tolerance and
    /// the pre-claimed row are exercised for real by
    /// `revision_74_creates_payment_indexes_and_seeds_cipher_numbers`.
    #[test]
    fn the_seed_never_overwrites_a_row() {
        let at = SOURCE
            .find("pub async fn seed_cipher_numbers_table(")
            .expect("the seed fn");
        let open = at + SOURCE[at..].find(OPEN).expect("its body");
        let mut depth = 0i64;
        let mut end = open;
        for (i, ch) in SOURCE[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    end = open + i;
                    break;
                }
            }
        }
        let body: String = SOURCE[open..=end]
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        for needle in [
            ".insert_many(",
            ".ordered(false)",
            "seed_failed_only_on_existing_rows(&error)",
        ] {
            assert!(body.contains(needle), "the seed must use {needle}: {body}");
        }
        for needle in [
            "\"$set",
            "$unset",
            "replace_one",
            "update_one",
            "update_many",
            "upsert",
            "order_id",
        ] {
            assert!(!body.contains(needle), "the seed must not use {needle}");
        }

        // Duplicate keys, and only duplicate keys, count as success.
        let at = SOURCE
            .find("fn seed_failed_only_on_existing_rows(")
            .expect("the duplicate-key rule");
        let rule: String = SOURCE[at..]
            .split("\n}\n")
            .next()
            .expect("its body")
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        for needle in [
            "ErrorKind::InsertMany(",
            "write_concern_error.is_none()",
            ".all(|write_error|write_error.code==11000)",
        ] {
            assert!(
                rule.contains(needle),
                "the rule must check {needle}: {rule}"
            );
        }
    }
}

#[cfg(test)]
mod prot_migration_tests {
    const SOURCE: &str = include_str!("scripts.rs");
    const INIT: &str = include_str!("init.rs");
    const OPEN: char = '\u{7b}';
    const CLOSE: char = '\u{7d}';

    /// Everything above the first test module: the shipping source.
    fn shipping(source: &'static str) -> &'static str {
        let end = source.find("#[cfg(test)]").unwrap_or(source.len());
        &source[..end]
    }

    /// Text from the brace at `open` through its matching close.
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces from byte {open}");
    }

    /// Brace depth of the shipping source at byte `at`.
    fn depth_at(at: usize) -> i64 {
        shipping(SOURCE)[..at]
            .chars()
            .map(|ch| match ch {
                OPEN => 1,
                CLOSE => -1,
                _ => 0,
            })
            .sum()
    }

    /// Where the one guard for `revision` starts, and its opening brace.
    fn guard(revision: i32) -> (usize, usize) {
        let needle = format!("if revision <= {revision} {OPEN}");
        let text = shipping(SOURCE);
        assert_eq!(text.matches(&needle).count(), 1, "exactly one `{needle}`");
        let at = text.find(&needle).expect("the guard");
        (at, at + needle.len() - 1)
    }

    /// The revision 76 guard carries the nesting trap the 72 to 74 guards
    /// are pinned against: nested inside the 74 block, a database already
    /// at 75 would skip the Prot collections forever. It names 74 and 76
    /// only, so S1's revision 75 block can land between them without
    /// touching this test.
    #[test]
    fn revision_76_guard_is_a_top_level_sibling_after_the_74_block() {
        let text = shipping(SOURCE);
        let (at_74, open_74) = guard(74);
        let (at_76, _) = guard(76);

        let block_74 = braced(text, open_74);
        assert!(
            !block_74.contains("if revision <= 76"),
            "the revision 76 guard must not be nested inside the 74 block"
        );
        assert!(
            at_76 > open_74 + block_74.len(),
            "the revision 76 guard must come after the 74 block closes"
        );

        let body = text
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + text[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (depth_at(at_74), depth_at(at_76)),
            (top_level, top_level),
            "the 74 and 76 guards must both sit at the top level of run_migrations"
        );
    }

    /// With the protected-channels block (revision 75) landed, the 76 guard
    /// is also pinned against it: nested inside the 75 block, a database
    /// already at 76 would never create the Prot collections.
    #[test]
    fn revision_76_guard_comes_after_the_75_block() {
        let text = shipping(SOURCE);
        let (_, open_75) = guard(75);
        let (at_76, _) = guard(76);

        let block_75 = braced(text, open_75);
        assert!(
            !block_75.contains("if revision <= 76"),
            "the revision 76 guard must not be nested inside the 75 block"
        );
        assert!(
            at_76 > open_75 + block_75.len(),
            "the revision 76 guard must come after the 75 block closes"
        );
    }

    /// Same contract as revision 74: the block creates the collections and
    /// indexes through the shared helpers, and a failure panics so delta
    /// never serves the ledger without its unique key.
    #[test]
    fn the_prot_block_runs_the_shared_helpers() {
        let (_, open) = guard(76);
        let block = braced(shipping(SOURCE), open);
        for needle in [
            "in PROT_COLLECTIONS",
            "create_prot_indexes(&db.db())",
            ".expect(\"Failed to create Prot indexes.\")",
        ] {
            assert!(
                block.contains(needle),
                "the revision 76 block must contain {needle}"
            );
        }
    }

    /// Fresh databases skip the migrations, so init.rs must build the same
    /// Prot schema through the same helpers.
    #[test]
    fn init_builds_the_prot_schema_through_the_shared_helpers() {
        let init = shipping(INIT);
        for needle in [
            "in PROT_COLLECTIONS",
            "create_prot_indexes(&db)",
            ".expect(\"Failed to create Prot indexes.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The revision 79 guard carries the same nesting trap: nested inside
    /// the 76 block, a database already at 77, 78 or 79 would skip the Prot
    /// tank collections forever. It names 76 and 79 only, so e2ee
    /// add-device's revision 77 block and protected-channels S2's 78 can
    /// land between them without touching this test.
    #[test]
    fn revision_79_guard_is_a_top_level_sibling_after_the_76_block() {
        let text = shipping(SOURCE);
        let (at_76, open_76) = guard(76);
        let (at_79, _) = guard(79);

        let block_76 = braced(text, open_76);
        assert!(
            !block_76.contains("if revision <= 79"),
            "the revision 79 guard must not be nested inside the 76 block"
        );
        assert!(
            at_79 > open_76 + block_76.len(),
            "the revision 79 guard must come after the 76 block closes"
        );

        let body = text
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + text[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (depth_at(at_76), depth_at(at_79)),
            (top_level, top_level),
            "the 76 and 79 guards must both sit at the top level of run_migrations"
        );
    }

    /// Same contract as revision 76: the block creates the tank collections
    /// and indexes through the shared helpers, and a failure panics so delta
    /// never serves a tank without its unique target key.
    #[test]
    fn the_prot_tank_block_runs_the_shared_helpers() {
        let (_, open) = guard(79);
        let block = braced(shipping(SOURCE), open);
        for needle in [
            "in PROT_TANK_COLLECTIONS",
            "create_prot_tank_indexes(&db.db())",
            ".expect(\"Failed to create Prot tank indexes.\")",
        ] {
            assert!(
                block.contains(needle),
                "the revision 79 block must contain {needle}"
            );
        }
    }

    /// Fresh databases skip the migrations, so init.rs must build the same
    /// Prot tank schema through the same helpers.
    #[test]
    fn init_builds_the_prot_tank_schema_through_the_shared_helpers() {
        let init = shipping(INIT);
        for needle in [
            "in PROT_TANK_COLLECTIONS",
            "create_prot_tank_indexes(&db)",
            ".expect(\"Failed to create Prot tank indexes.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The revision 81 guard carries the same nesting trap: nested inside
    /// the 79 block (or any earlier one), a database already at 80 or 81
    /// would skip the Prot store collections and the unique token index
    /// forever. S4's revision 80 block landed between them, so the 81 guard
    /// is also pinned after the 80 block closes.
    #[test]
    fn revision_81_guard_is_a_top_level_sibling() {
        let text = shipping(SOURCE);
        let (at_79, open_79) = guard(79);
        let (at_80, open_80) = guard(80);
        let (at_81, _) = guard(81);

        let block_80 = braced(text, open_80);
        assert!(
            !block_80.contains("if revision <= 81"),
            "the revision 81 guard must not be nested inside the 80 block"
        );
        assert!(
            at_81 > open_80 + block_80.len(),
            "the revision 81 guard must come after the 80 block closes"
        );

        let block_79 = braced(text, open_79);
        assert!(
            !block_79.contains("if revision <= 81"),
            "the revision 81 guard must not be nested inside the 79 block"
        );
        assert!(
            at_81 > open_79 + block_79.len(),
            "the revision 81 guard must come after the 79 block closes"
        );

        let body = text
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + text[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (depth_at(at_79), depth_at(at_80), depth_at(at_81)),
            (top_level, top_level, top_level),
            "the 79, 80 and 81 guards must all sit at the top level of run_migrations"
        );
    }

    /// Same contract as revision 76: the block creates the store collections
    /// and indexes through the shared helpers, and a failure panics so delta
    /// never issues an intent without its unique token index.
    #[test]
    fn the_prot_store_block_runs_the_shared_helpers() {
        let (_, open) = guard(81);
        let block = braced(shipping(SOURCE), open);
        for needle in [
            "in PROT_STORE_COLLECTIONS",
            "create_prot_store_indexes(&db.db())",
            ".expect(\"Failed to create Prot store indexes.\")",
        ] {
            assert!(
                block.contains(needle),
                "the revision 81 block must contain {needle}"
            );
        }
    }

    /// Fresh databases skip the migrations, so init.rs must build the same
    /// Prot store schema through the same helpers.
    #[test]
    fn init_builds_the_prot_store_schema_through_the_shared_helpers() {
        let init = shipping(INIT);
        for needle in [
            "in PROT_STORE_COLLECTIONS",
            "create_prot_store_indexes(&db)",
            ".expect(\"Failed to create Prot store indexes.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The revision 83 guard carries the same nesting trap: nested inside
    /// the 81 block (or any earlier one), a database already at 82 or 83
    /// would skip the S3 collections and indexes forever. Passkeys' 82 block
    /// sits between them, so the 83 guard is also pinned after it closes.
    #[test]
    fn revision_83_guard_is_a_top_level_sibling() {
        let text = shipping(SOURCE);
        let (at_80, open_80) = guard(80);
        let (at_81, open_81) = guard(81);
        let (at_82, open_82) = guard(82);
        let (at_83, _) = guard(83);

        let block_82 = braced(text, open_82);
        assert!(
            !block_82.contains("if revision <= 83"),
            "the revision 83 guard must not be nested inside the 82 block"
        );
        assert!(
            at_83 > open_82 + block_82.len(),
            "the revision 83 guard must come after the 82 block closes"
        );

        let block_81 = braced(text, open_81);
        assert!(
            !block_81.contains("if revision <= 83"),
            "the revision 83 guard must not be nested inside the 81 block"
        );
        assert!(
            at_83 > open_81 + block_81.len(),
            "the revision 83 guard must come after the 81 block closes"
        );

        let block_80 = braced(text, open_80);
        assert!(
            !block_80.contains("if revision <= 83"),
            "the revision 83 guard must not be nested inside the 80 block"
        );

        let body = text
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + text[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (
                depth_at(at_80),
                depth_at(at_81),
                depth_at(at_82),
                depth_at(at_83)
            ),
            (top_level, top_level, top_level, top_level),
            "the 80, 81, 82 and 83 guards must all sit at the top level of run_migrations"
        );
    }

    /// Same contract as revision 80: the block creates the S3 collections
    /// (tolerating only NamespaceExists) and the indexes through the shared
    /// helper, and a failure panics so the revision is never advanced
    /// without them.
    #[test]
    fn the_protected_blob_block_runs_the_shared_helpers() {
        let (_, open) = guard(83);
        let block = braced(shipping(SOURCE), open);
        for needle in [
            "in PROTECTED_BLOB_COLLECTIONS",
            "command.code == 48",
            "create_protected_blob_indexes(&db.db())",
            ".expect(\"Failed to create protected channel blob indexes.\")",
            "create_protected_egress_indexes(&db.db())",
            ".expect(\"Failed to create protected channel egress indexes.\")",
        ] {
            assert!(
                block.contains(needle),
                "the revision 83 block must contain {needle}"
            );
        }
        assert!(
            !block.contains(".ok()"),
            "the revision 83 block must not swallow a failure"
        );
    }

    /// Fresh databases skip the migrations, so init.rs must build the same
    /// S3 schema through the same helpers.
    #[test]
    fn init_builds_the_protected_blob_schema_through_the_shared_helpers() {
        let init = shipping(INIT);
        for needle in [
            "in PROTECTED_BLOB_COLLECTIONS",
            "create_protected_blob_indexes(&db)",
            ".expect(\"Failed to create protected channel blob indexes.\")",
            "create_protected_egress_indexes(&db)",
            ".expect(\"Failed to create protected channel egress indexes.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }
}

/// The passkeys block is found by its content, never through its own
/// number: it was found through `LATEST_REVISION - 1` until protected
/// channels S3 (83), message_expiries (84) and e2ee_dm_marks (85)
/// followed it. The last-guard tests below still read the constant.
#[cfg(test)]
mod passkeys_migration_tests {
    use super::LATEST_REVISION;

    const SOURCE: &str = include_str!("scripts.rs");
    const INIT: &str = include_str!("init.rs");
    const OPEN: char = '\u{7b}';
    const CLOSE: char = '\u{7d}';

    /// Everything above the first test module: the shipping source.
    fn shipping(source: &'static str) -> &'static str {
        let end = source.find("#[cfg(test)]").unwrap_or(source.len());
        &source[..end]
    }

    /// Text from the brace at `open` through its matching close.
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces from byte {open}");
    }

    /// Brace depth of the shipping source at byte `at`.
    fn depth_at(at: usize) -> i64 {
        shipping(SOURCE)[..at]
            .chars()
            .map(|ch| match ch {
                OPEN => 1,
                CLOSE => -1,
                _ => 0,
            })
            .sum()
    }

    /// Where the one guard for `revision` starts, and its opening brace.
    fn guard(revision: i32) -> (usize, usize) {
        let needle = format!("if revision <= {revision} {OPEN}");
        let text = shipping(SOURCE);
        assert_eq!(text.matches(&needle).count(), 1, "exactly one `{needle}`");
        let at = text.find(&needle).expect("the guard");
        (at, at + needle.len() - 1)
    }

    /// The passkeys block: the one guarded block that creates the passkeys
    /// collection, among the guards after 77. Found by its content rather
    /// than by `LATEST_REVISION - 1`, because protected channels S3 (83)
    /// and message_expiries (84) follow it.
    fn passkeys_block() -> &'static str {
        let blocks: Vec<&str> = guards()
            .into_iter()
            .filter(|revision| *revision > 77)
            .map(|revision| braced(shipping(SOURCE), guard(revision).1))
            .filter(|block| block.contains(".create_collection(super::init::PASSKEYS_COLLECTION)"))
            .collect();
        assert_eq!(
            blocks.len(),
            1,
            "exactly one block creates the passkeys collection"
        );
        blocks[0]
    }

    /// Every numeric revision guard of `run_migrations`, in source order.
    fn guards() -> Vec<i32> {
        let text = shipping(SOURCE);
        text.match_indices("if revision <= ")
            .map(|(at, needle)| {
                let digits: String = text[at + needle.len()..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                digits.parse().expect("a numeric revision guard")
            })
            .collect()
    }

    /// `LATEST_REVISION` is one past the highest guard, that guard exists
    /// exactly once, and it is the last one in the source. Holds with the
    /// reserved gap between 77 and the passkeys block, and after a renumber.
    #[test]
    fn latest_revision_is_one_past_the_last_guard() {
        let guards = guards();
        assert_eq!(
            guards.iter().max(),
            Some(&(LATEST_REVISION - 1)),
            "LATEST_REVISION MUST BE +1 to the last migration"
        );
        assert_eq!(
            guards.last(),
            Some(&(LATEST_REVISION - 1)),
            "the highest guard must be the last block of run_migrations"
        );
        assert_eq!(
            guards
                .iter()
                .filter(|guard| **guard == LATEST_REVISION - 1)
                .count(),
            1,
            "exactly one block for the last revision"
        );
    }

    /// The nesting trap of the earlier pins, for the last block: nested
    /// inside the 77 block, a database already past 77 would never run it
    /// (nor create the passkeys collection, pinned separately). 77 is named
    /// because the passkeys block and every later one follow it in this
    /// tree; the last guard itself is read from the constant.
    #[test]
    fn the_last_guard_is_a_top_level_sibling_after_the_77_block() {
        let text = shipping(SOURCE);
        let (at_77, open_77) = guard(77);
        let (at_last, _) = guard(LATEST_REVISION - 1);
        assert!(LATEST_REVISION - 1 > 77, "the last guard comes after 77");

        let block_77 = braced(text, open_77);
        assert!(
            !block_77.contains("PASSKEYS_COLLECTION"),
            "the passkeys block must not be nested inside the 77 block"
        );
        assert!(
            at_last > open_77 + block_77.len(),
            "the last guard must come after the 77 block closes"
        );

        let body = text
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + text[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (depth_at(at_77), depth_at(at_last)),
            (top_level, top_level),
            "the 77 and last guards must both sit at the top level of run_migrations"
        );
    }

    /// The block builds the collection and both indexes from the spec
    /// init.rs uses; a failed createIndexes panics, so the revision is never
    /// advanced without the unique credential_id index.
    #[test]
    fn the_passkeys_block_builds_the_shared_spec() {
        let block = passkeys_block();
        let needles = [
            ".create_collection(super::init::PASSKEYS_COLLECTION)",
            "\"createIndexes\": super::init::PASSKEYS_COLLECTION",
            "\"indexes\": super::init::passkeys_indexes()",
            ".expect(\"Failed to create passkeys indexes.\")",
        ];
        let mut from = 0;
        for needle in needles {
            let at = block[from..]
                .find(needle)
                .unwrap_or_else(|| panic!("the passkeys block must contain, in order: {needle}"));
            from += at + needle.len();
        }
    }

    /// Fresh databases skip the migrations, so init.rs must build the same
    /// passkeys schema from the same spec.
    #[test]
    fn init_builds_the_passkeys_schema_from_the_shared_spec() {
        let init = shipping(INIT);
        for needle in [
            "db.create_collection(PASSKEYS_COLLECTION)",
            "\"createIndexes\": PASSKEYS_COLLECTION",
            "\"indexes\": passkeys_indexes()",
            ".expect(\"Failed to create passkeys indexes.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The block must not mark existing accounts as having no password. The
    /// stored data cannot tell an account created through Google or Apple
    /// from a password account that linked one later, and a wrongly marked
    /// account would have its real password refused. So the block may not
    /// name the flag or the collection at all, in code or in a comment, and
    /// no helper elsewhere in the shipping source may name the flag either.
    #[test]
    fn the_passkeys_block_never_touches_accounts() {
        let block = passkeys_block().to_lowercase();
        for needle in ["password_absent", "accounts"] {
            assert!(
                !block.contains(needle),
                "the passkeys block must only create the passkeys indexes; found {needle}"
            );
        }

        // A backfill moved into a helper the block calls would slip past the
        // scan above; no migration code has a reason to name the flag.
        assert!(
            !shipping(SOURCE).to_lowercase().contains("password_absent"),
            "no migration may write the flag onto existing documents"
        );
    }
}

/// The guest accounts block is found by its content, never through its own
/// number, so a renumber leaves this module alone.
#[cfg(test)]
mod guest_migration_tests {
    const SOURCE: &str = include_str!("scripts.rs");
    const INIT: &str = include_str!("init.rs");
    const OPEN: char = '\u{7b}';
    const CLOSE: char = '\u{7d}';

    /// Everything above the first test module: the shipping source.
    fn shipping(source: &'static str) -> &'static str {
        let end = source.find("#[cfg(test)]").unwrap_or(source.len());
        &source[..end]
    }

    /// Text from the brace at `open` through its matching close.
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces from byte {open}");
    }

    /// Brace depth of the shipping source at byte `at`.
    fn depth_at(at: usize) -> i64 {
        shipping(SOURCE)[..at]
            .chars()
            .map(|ch| match ch {
                OPEN => 1,
                CLOSE => -1,
                _ => 0,
            })
            .sum()
    }

    /// Where the one guard for `revision` starts, and its opening brace.
    fn guard(revision: i32) -> (usize, usize) {
        let needle = format!("if revision <= {revision} {OPEN}");
        let text = shipping(SOURCE);
        assert_eq!(text.matches(&needle).count(), 1, "exactly one `{needle}`");
        let at = text.find(&needle).expect("the guard");
        (at, at + needle.len() - 1)
    }

    /// Every numeric revision guard of `run_migrations`, in source order.
    fn guards() -> Vec<i32> {
        let text = shipping(SOURCE);
        text.match_indices("if revision <= ")
            .map(|(at, needle)| {
                let digits: String = text[at + needle.len()..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                digits.parse().expect("a numeric revision guard")
            })
            .collect()
    }

    /// The revision of the guest block: the one guard after protected
    /// channels S3 (83) whose block calls the shared helper.
    fn guest_revision() -> i32 {
        let revisions: Vec<i32> = guards()
            .into_iter()
            .filter(|revision| *revision > 83)
            .filter(|revision| {
                braced(shipping(SOURCE), guard(*revision).1).contains("create_guest_indexes(")
            })
            .collect();
        assert_eq!(
            revisions.len(),
            1,
            "exactly one block creates the guest indexes"
        );
        revisions[0]
    }

    /// The body of `create_guest_indexes`.
    fn helper_body() -> &'static str {
        let text = shipping(SOURCE);
        let at = text
            .find("pub async fn create_guest_indexes(")
            .expect("the shared helper");
        let open = at + text[at..].find(OPEN).expect("its body");
        braced(text, open)
    }

    /// The nesting trap of the earlier pins: nested inside the 83 block (or
    /// a later one), a database already past that block would never get the
    /// guest indexes. The migrations call the helper once, from one block.
    #[test]
    fn the_guest_guard_is_a_top_level_sibling_after_the_83_block() {
        let text = shipping(SOURCE);
        let (at_83, open_83) = guard(83);
        let (at_guest, _) = guard(guest_revision());

        assert_eq!(
            text.matches("create_guest_indexes(&db.db())").count(),
            1,
            "exactly one call of the helper in the migrations"
        );

        let block_83 = braced(text, open_83);
        assert!(
            !block_83.contains("create_guest_indexes("),
            "the guest block must not be nested inside the 83 block"
        );
        assert!(
            at_guest > open_83 + block_83.len(),
            "the guest guard must come after the 83 block closes"
        );

        let body = text
            .find("pub async fn run_migrations(")
            .expect("run_migrations");
        let body_open = body + text[body..].find(OPEN).expect("its body");
        let top_level = depth_at(body_open) + 1;
        assert_eq!(
            (depth_at(at_83), depth_at(at_guest)),
            (top_level, top_level),
            "the 83 and guest guards must both sit at the top level of run_migrations"
        );
    }

    /// Same contract as revision 83: the indexes come from the shared
    /// helper and a failure panics, so the revision is never advanced
    /// without them. Indexes only: the block writes, removes and creates
    /// nothing else.
    #[test]
    fn the_guest_block_runs_the_shared_helper_and_nothing_else() {
        let block = braced(shipping(SOURCE), guard(guest_revision()).1);
        for needle in [
            "create_guest_indexes(&db.db())",
            ".expect(\"Failed to create guest indexes.\")",
        ] {
            assert!(
                block.contains(needle),
                "the guest block must contain {needle}"
            );
        }
        assert!(
            !block.contains(".ok()"),
            "the guest block must not swallow a failure"
        );
        for needle in [
            "update_",
            "insert_",
            "replace_",
            "delete_",
            "drop",
            "create_collection",
            "run_command",
            ".col::<",
        ] {
            assert!(
                !block.contains(needle),
                "the guest block must only create the guest indexes; found {needle}"
            );
        }
    }

    /// The helper creates exactly two indexes, both on `users`, both
    /// sparse, under their pinned names. Not unique (many guests share a
    /// server and an expiry), and never a TTL index: that would remove the
    /// user document alone and leave everything else the purge cleans up.
    #[test]
    fn the_guest_helper_creates_exactly_the_two_sparse_indexes() {
        let body = helper_body();
        let needles = [
            "\"createIndexes\": \"users\"",
            "\"guest.expires_at\": 1_i32",
            "\"name\": \"guest_expires_at\"",
            "\"sparse\": true",
            "\"guest.server\": 1_i32",
            "\"name\": \"guest_server\"",
            "\"sparse\": true",
        ];
        let mut from = 0;
        for needle in needles {
            let at = body[from..]
                .find(needle)
                .unwrap_or_else(|| panic!("the guest helper must contain, in order: {needle}"));
            from += at + needle.len();
        }
        for (needle, count) in [
            ("\"createIndexes\"", 1),
            ("\"key\"", 2),
            ("\"name\"", 2),
            ("\"sparse\": true", 2),
            ("1_i32", 2),
        ] {
            assert_eq!(
                body.matches(needle).count(),
                count,
                "the guest helper must contain {needle} exactly {count} times"
            );
        }
        for needle in ["unique", "expireAfterSeconds", "partialFilterExpression"] {
            assert!(
                !body.contains(needle),
                "the guest indexes are plain sparse indexes; found {needle}"
            );
        }
    }

    /// Fresh databases skip the migrations, so init.rs must build the same
    /// guest indexes through the same helper.
    #[test]
    fn init_builds_the_guest_indexes_through_the_shared_helper() {
        let init = shipping(INIT);
        for needle in [
            "create_guest_indexes(&db)",
            ".expect(\"Failed to create guest indexes.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }
}

#[cfg(test)]
mod message_expiries_migration_tests {
    use super::LATEST_REVISION;
    use crate::{
        mongodb::bson::{doc, Bson, Document},
        Database,
    };

    const SOURCE: &str = include_str!("scripts.rs");
    const INIT: &str = include_str!("init.rs");
    const OPEN: char = '\u{7b}';
    const CLOSE: char = '\u{7d}';

    /// Everything above the first test module: the shipping source.
    fn shipping(source: &'static str) -> &'static str {
        let end = source.find("#[cfg(test)]").unwrap_or(source.len());
        &source[..end]
    }

    /// Text from the brace at `open` through its matching close.
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces from byte {open}");
    }

    /// The message_expiries block, guarded by 84. It was the last block
    /// until e2ee_dm_marks (85) followed it, so it is found by its own
    /// number.
    fn last_block() -> &'static str {
        let needle = format!("if revision <= 84 {OPEN}");
        let text = shipping(SOURCE);
        assert_eq!(text.matches(&needle).count(), 1, "exactly one `{needle}`");
        let at = text.find(&needle).expect("the guard");
        braced(text, at + needle.len() - 1)
    }

    /// Every revision guard from 72 up to the last is present exactly once,
    /// so no block can be skipped by a database that stores the number in
    /// between. It was red on the Slice 2 branch alone until protected
    /// channels S3's block 83 landed under message_expiries (84); a later
    /// block that leaves a hole, or a renumber that repeats a guard, fails
    /// here. Loud by design.
    #[test]
    fn no_revision_guard_is_missing_below_the_last() {
        let text = shipping(SOURCE);
        let missing: Vec<i32> = (72..LATEST_REVISION)
            .filter(|revision| {
                text.matches(&format!("if revision <= {revision} {OPEN}"))
                    .count()
                    != 1
            })
            .collect();
        assert!(
            missing.is_empty(),
            "revision guards missing or repeated: {missing:?}. 83 is protected channels S3's block, 84 is message_expiries, 85 is e2ee_dm_marks"
        );
    }

    /// The message_expiries block builds the collection and its index
    /// from the spec init.rs uses; a failed createIndexes panics, so the
    /// revision is never advanced without it.
    #[test]
    fn the_message_expiries_block_builds_the_shared_spec() {
        assert!(LATEST_REVISION - 1 >= 84, "the message_expiries guard");
        let block = last_block();
        let needles = [
            ".create_collection(super::init::MESSAGE_EXPIRIES_COLLECTION)",
            "\"createIndexes\": super::init::MESSAGE_EXPIRIES_COLLECTION",
            "\"indexes\": super::init::message_expiries_indexes()",
            ".expect(\"Failed to create message_expiries indexes.\")",
        ];
        let mut from = 0;
        for needle in needles {
            let at = block[from..].find(needle).unwrap_or_else(|| {
                panic!("the message_expiries block must contain, in order: {needle}")
            });
            from += at + needle.len();
        }
        assert!(
            !block.contains("PASSKEYS_COLLECTION"),
            "the passkeys block is a separate guard"
        );
    }

    /// Fresh databases skip the migrations, so init.rs builds the same
    /// collection and index from the same spec.
    #[test]
    fn init_builds_the_message_expiries_schema_from_the_shared_spec() {
        let init = shipping(INIT);
        for needle in [
            "db.create_collection(MESSAGE_EXPIRIES_COLLECTION)",
            "\"createIndexes\": MESSAGE_EXPIRIES_COLLECTION",
            "\"indexes\": message_expiries_indexes()",
            ".expect(\"Failed to create message_expiries indexes.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The indexes of `message_expiries`, spelled out here rather than read
    /// from `init::message_expiries_indexes()`, so a drift in the shared
    /// spec fails: `_id_` and `state_expires_at` on (state, expires_at)
    async fn assert_has_the_message_expiries_schema(mongo: &crate::MongoDb) {
        let collections = mongo
            .db()
            .list_collection_names()
            .await
            .expect("list collections");
        assert!(
            collections.iter().any(|name| name == "message_expiries"),
            "message_expiries missing from {collections:?}"
        );

        let listed = mongo
            .db()
            .run_command(doc! { "listIndexes": "message_expiries" })
            .await
            .expect("listIndexes");
        let mut indexes: Vec<Document> = listed
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .expect("a listIndexes first batch")
            .iter()
            .filter_map(|index| index.as_document().cloned())
            .collect();
        indexes.sort_by(|a, b| a.get_str("name").ok().cmp(&b.get_str("name").ok()));
        let names: Vec<&str> = indexes
            .iter()
            .map(|index| index.get_str("name").expect("name"))
            .collect();
        assert_eq!(names, ["_id_", "state_expires_at"], "{indexes:?}");

        let key: Vec<(String, Bson)> = indexes[1]
            .get_document("key")
            .expect("key")
            .iter()
            .map(|(field, order)| (field.clone(), order.clone()))
            .collect();
        assert_eq!(
            key,
            vec![
                ("state".to_string(), Bson::Int32(1)),
                ("expires_at".to_string(), Bson::Int32(1))
            ],
            "keyed on (state, expires_at), in that order"
        );
    }

    /// A fresh database (init.rs) carries the collection and its index
    #[tokio::test]
    async fn init_creates_the_message_expiries_index() {
        // Named by hand: `database_test!` names the database after this
        // file's path and line, past MongoDB's 63-character limit.
        let db = crate::DatabaseInfo::Test("migration_init_msg_expiries".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_message_expiries_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// The block takes a database at 84 to LATEST_REVISION and builds the
    /// collection and index; a database at 82 runs the passkeys block, S3's
    /// block, this one and then e2ee_dm_marks; a re-run keeps the rows; a database at
    /// LATEST_REVISION runs nothing (a dropped index stays dropped)
    #[tokio::test]
    async fn the_message_expiries_migration_creates_the_index_and_is_rerunnable() {
        let db = crate::DatabaseInfo::Test("migration_rev84_msg_expiries".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            assert_eq!(super::run_migrations(&mongo, 84).await, LATEST_REVISION);
            assert_has_the_message_expiries_schema(&mongo).await;

            mongo
                .col::<Document>("message_expiries")
                .insert_one(doc! { "_id": "M1", "channel": "C1", "state": "pending" })
                .await
                .expect("insert a row");

            assert_eq!(
                super::run_migrations(&mongo, 82).await,
                LATEST_REVISION,
                "from 82: passkeys, S3, message_expiries again, then e2ee_dm_marks"
            );
            assert_has_the_message_expiries_schema(&mongo).await;
            assert_eq!(
                mongo
                    .col::<Document>("message_expiries")
                    .count_documents(doc! {})
                    .await
                    .expect("count"),
                1,
                "a re-run keeps the rows"
            );

            mongo
                .db()
                .run_command(doc! { "dropIndexes": "message_expiries", "index": "state_expires_at" })
                .await
                .expect("drop the index");
            assert_eq!(
                super::run_migrations(&mongo, LATEST_REVISION).await,
                LATEST_REVISION
            );
            let names = mongo
                .col::<Document>("message_expiries")
                .list_index_names()
                .await
                .expect("list indexes");
            assert_eq!(names, ["_id_"], "a database at the latest revision runs nothing");
        }

        db.drop_database().await;
        guard.disarm();
    }
}

/// The e2ee_dm_marks block (85, LATEST 86) is found through
/// `LATEST_REVISION - 1`; a renumber at land time changes the guard, the
/// constant, the pin above and the `85` literals below.
#[cfg(test)]
mod e2ee_dm_marks_migration_tests {
    use super::LATEST_REVISION;
    use crate::{
        mongodb::bson::{doc, Bson, Document},
        Database,
    };

    const SOURCE: &str = include_str!("scripts.rs");
    const INIT: &str = include_str!("init.rs");
    const OPEN: char = 0x7b_u8 as char;
    const CLOSE: char = 0x7d_u8 as char;

    /// Everything above the first test module: the shipping source.
    fn shipping(source: &'static str) -> &'static str {
        let end = source.find("#[cfg(test)]").unwrap_or(source.len());
        &source[..end]
    }

    /// Text from the brace at `open` through its matching close.
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces from byte {open}");
    }

    /// The e2ee_dm_marks block, guarded by 85. It was the last block until
    /// guest accounts (86) followed it, so it is found by its own number.
    fn last_block() -> &'static str {
        let needle = format!("if revision <= 85 {OPEN}");
        let text = shipping(SOURCE);
        assert_eq!(text.matches(&needle).count(), 1, "exactly one `{needle}`");
        let at = text.find(&needle).expect("the guard");
        braced(text, at + needle.len() - 1)
    }

    /// The last block is the e2ee_dm_marks block: it builds the collection
    /// and the recipients index from the spec init.rs uses (a failed
    /// createIndexes panics), then reads the device owners from
    /// e2ee_identity and sets `has_devices` on them in chunks of 1000.
    ///
    /// Controls: the backfill or the index step removed from the block, or
    /// the block renumbered without the constant.
    #[test]
    fn the_e2ee_dm_marks_block_is_last_and_builds_the_shared_spec() {
        assert!(LATEST_REVISION - 1 >= 85, "the e2ee_dm_marks guard");
        let block = last_block();
        let needles = [
            ".create_collection(super::init::E2EE_DM_MARKS_COLLECTION)",
            "\"createIndexes\": super::init::E2EE_DM_MARKS_COLLECTION",
            "\"indexes\": [super::init::e2ee_dm_marks_index()]",
            ".expect(\"Failed to create e2ee_dm_marks recipients index.\")",
            ".col::<Document>(\"e2ee_identity\")",
            ".distinct(\"user_id\", doc! {})",
            ".chunks(1000)",
            ".col::<Document>(\"users\")",
            "\"$set\": { \"has_devices\": true }",
        ];
        let mut from = 0;
        for needle in needles {
            let at = block[from..].find(needle).unwrap_or_else(|| {
                panic!("the e2ee_dm_marks block must contain, in order: {needle}")
            });
            from += at + needle.len();
        }
        assert!(
            !block.contains("PASSKEYS_COLLECTION"),
            "the passkeys block is a separate guard"
        );
    }

    /// Fresh databases skip the migrations, so init.rs builds the same
    /// collection and index from the same spec.
    #[test]
    fn init_builds_the_e2ee_dm_marks_schema_from_the_shared_spec() {
        let init = shipping(INIT);
        for needle in [
            "db.create_collection(E2EE_DM_MARKS_COLLECTION)",
            "\"createIndexes\": E2EE_DM_MARKS_COLLECTION",
            "\"indexes\": [e2ee_dm_marks_index()]",
            ".expect(\"Failed to create e2ee_dm_marks recipients index.\")",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    /// The indexes of `e2ee_dm_marks`, spelled out here rather than read
    /// from `init::e2ee_dm_marks_index()`, so a drift in the shared spec
    /// fails: `_id_` and `recipients` on `{ recipients: 1 }`
    async fn assert_has_the_e2ee_dm_marks_schema(mongo: &crate::MongoDb) {
        let collections = mongo
            .db()
            .list_collection_names()
            .await
            .expect("list collections");
        assert!(
            collections.iter().any(|name| name == "e2ee_dm_marks"),
            "e2ee_dm_marks missing from {collections:?}"
        );

        let listed = mongo
            .db()
            .run_command(doc! { "listIndexes": "e2ee_dm_marks" })
            .await
            .expect("listIndexes");
        let mut indexes: Vec<Document> = listed
            .get_document("cursor")
            .and_then(|cursor| cursor.get_array("firstBatch"))
            .expect("a listIndexes first batch")
            .iter()
            .filter_map(|index| index.as_document().cloned())
            .collect();
        indexes.sort_by(|a, b| a.get_str("name").ok().cmp(&b.get_str("name").ok()));
        let names: Vec<&str> = indexes
            .iter()
            .map(|index| index.get_str("name").expect("name"))
            .collect();
        assert_eq!(names, ["_id_", "recipients"], "{indexes:?}");

        let key: Vec<(String, Bson)> = indexes[1]
            .get_document("key")
            .expect("key")
            .iter()
            .map(|(field, order)| (field.clone(), order.clone()))
            .collect();
        assert_eq!(
            key,
            vec![("recipients".to_string(), Bson::Int32(1))],
            "keyed on recipients alone"
        );
    }

    /// A fresh database (init.rs) carries the collection and its index
    #[tokio::test]
    async fn init_creates_the_e2ee_dm_marks_index() {
        // Named by hand: `database_test!` names the database after this
        // file's path and line, past MongoDB's 63-character limit.
        let db = crate::DatabaseInfo::Test("migration_init_dm_marks".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // Indexes exist only on MongoDB.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            super::super::init::create_database(&mongo).await;
            assert_has_the_e2ee_dm_marks_schema(&mongo).await;
        }

        db.drop_database().await;
        guard.disarm();
    }

    /// Accounts holding `has_devices: true`, sorted
    async fn flagged(mongo: &crate::MongoDb) -> Vec<String> {
        let mut cursor = mongo
            .col::<Document>("users")
            .find(doc! { "has_devices": true })
            .await
            .expect("find flagged users");
        let mut ids = Vec::new();
        while cursor.advance().await.expect("advance") {
            let row = cursor.deserialize_current().expect("a user row");
            ids.push(row.get_str("_id").expect("a string _id").to_string());
        }
        ids.sort_unstable();
        ids
    }

    /// The block takes a database at 85 to LATEST_REVISION, builds the
    /// index and sets `has_devices` on exactly the accounts with an identity
    /// row (1001 of them, so the backfill crosses a chunk boundary), and on
    /// no other account. A re-run from 82 (passkeys, protected channels S3, message_expiries,
    /// then this block) keeps the marks and the flags; a database at
    /// LATEST_REVISION runs nothing.
    ///
    /// Controls: the backfill removed (no account flagged), the chunk loop
    /// stopping after the first chunk (1000, not 1001), the `$in` filter
    /// dropped (U-NONE flagged), the index step removed (schema assertion).
    #[tokio::test]
    async fn the_e2ee_dm_marks_migration_builds_the_index_and_backfills_the_flag() {
        let db = crate::DatabaseInfo::Test("migration_rev85_dm_marks".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            // 1001 accounts with one device each, one of them with a second
            // device, and one account with none
            let with_device: Vec<String> = (0..1001).map(|n| format!("U{n:04}")).collect();
            let mut identities: Vec<Document> = with_device
                .iter()
                .map(|user| {
                    doc! {
                        "_id": format!("{user}:D1"),
                        "user_id": user.as_str(),
                        "device_id": "D1"
                    }
                })
                .collect();
            identities.push(doc! { "_id": "U0000:D2", "user_id": "U0000", "device_id": "D2" });
            mongo
                .col::<Document>("e2ee_identity")
                .insert_many(identities)
                .await
                .expect("insert identities");
            let mut users: Vec<Document> = with_device
                .iter()
                .map(|user| doc! { "_id": user.as_str(), "username": user.as_str() })
                .collect();
            users.push(doc! { "_id": "U-NONE", "username": "none" });
            mongo
                .col::<Document>("users")
                .insert_many(users)
                .await
                .expect("insert users");

            assert_eq!(super::run_migrations(&mongo, 85).await, LATEST_REVISION);
            assert_has_the_e2ee_dm_marks_schema(&mongo).await;
            assert_eq!(
                flagged(&mongo).await,
                with_device,
                "exactly the device owners"
            );
            let none = mongo
                .col::<Document>("users")
                .find_one(doc! { "_id": "U-NONE" })
                .await
                .expect("find")
                .expect("the account without a device");
            assert!(
                !none.contains_key("has_devices"),
                "an account without a device is left as it is: {none:?}"
            );

            mongo
                .col::<Document>("e2ee_dm_marks")
                .insert_one(doc! { "_id": "C1", "recipients": ["U0000", "U0001"] })
                .await
                .expect("insert a mark");

            assert_eq!(
                super::run_migrations(&mongo, 82).await,
                LATEST_REVISION,
                "from 82: passkeys, protected channels S3, message_expiries, then e2ee_dm_marks again"
            );
            assert_has_the_e2ee_dm_marks_schema(&mongo).await;
            assert_eq!(
                flagged(&mongo).await,
                with_device,
                "a re-run changes no flag"
            );
            assert_eq!(
                mongo
                    .col::<Document>("e2ee_dm_marks")
                    .count_documents(doc! {})
                    .await
                    .expect("count"),
                1,
                "a re-run keeps the marks"
            );

            // At LATEST_REVISION nothing runs: a dropped index stays dropped
            // and a new device owner is not flagged
            mongo
                .db()
                .run_command(doc! { "dropIndexes": "e2ee_dm_marks", "index": "recipients" })
                .await
                .expect("drop the index");
            mongo
                .col::<Document>("e2ee_identity")
                .insert_one(doc! { "_id": "U-NONE:D1", "user_id": "U-NONE", "device_id": "D1" })
                .await
                .expect("insert an identity");
            assert_eq!(
                super::run_migrations(&mongo, LATEST_REVISION).await,
                LATEST_REVISION
            );
            let names = mongo
                .col::<Document>("e2ee_dm_marks")
                .list_index_names()
                .await
                .expect("list indexes");
            assert_eq!(
                names,
                ["_id_"],
                "a database at the latest revision runs nothing"
            );
            assert_eq!(flagged(&mongo).await, with_device);
        }

        db.drop_database().await;
        guard.disarm();
    }
}

/// The notification-prefs block (revision 89). A renumber at land time
/// changes the guard, the constant, the pin above and the `89` literal
/// below.
#[cfg(test)]
mod notification_prefs_migration_tests {
    use super::{backfill_notification_prefs, notification_prefs_row, LATEST_REVISION};
    use crate::{
        mongodb::bson::{doc, Bson, Document},
        Database, NotifyLevel,
    };

    const SOURCE: &str = include_str!("scripts.rs");
    const INIT: &str = include_str!("init.rs");
    const OPEN: char = 0x7b_u8 as char;
    const CLOSE: char = 0x7d_u8 as char;
    const NOW: i64 = 1_766_000_000_000;

    /// Everything above the first test module: the shipping source.
    fn shipping(source: &'static str) -> &'static str {
        let end = source.find("#[cfg(test)]").unwrap_or(source.len());
        &source[..end]
    }

    /// Text from the brace at `open` through its matching close.
    fn braced(text: &str, open: usize) -> &str {
        let mut depth = 0i64;
        for (i, ch) in text[open..].char_indices() {
            if ch == OPEN {
                depth += 1;
            } else if ch == CLOSE {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=open + i];
                }
            }
        }
        panic!("unbalanced braces from byte {open}");
    }

    fn block() -> &'static str {
        let needle = format!("if revision <= 89 {OPEN}");
        let text = shipping(SOURCE);
        assert_eq!(text.matches(&needle).count(), 1, "exactly one `{needle}`");
        let at = text.find(&needle).expect("the guard");
        braced(text, at + needle.len() - 1)
    }

    /// The block builds the collection and both indexes from the spec
    /// init.rs uses, then runs the tested backfill. Controls: the index step
    /// or the backfill removed from the block.
    #[test]
    fn the_notification_prefs_block_builds_the_shared_spec_then_backfills() {
        assert!(
            LATEST_REVISION - 1 >= 89,
            "the notification-prefs guard is inside the ladder"
        );
        let block = block();
        let needles = [
            ".create_collection(super::init::NOTIFICATION_PREFS_COLLECTION)",
            "\"createIndexes\": super::init::NOTIFICATION_PREFS_COLLECTION",
            "\"indexes\": super::init::notification_prefs_indexes()",
            ".expect(\"Failed to create notification_prefs indexes.\")",
            "backfill_notification_prefs(db, crate::now_ms())",
        ];
        let mut from = 0;
        for needle in needles {
            let at = block[from..].find(needle).unwrap_or_else(|| {
                panic!("the notification-prefs block must contain, in order: {needle}")
            });
            from += at + needle.len();
        }
    }

    /// Fresh databases skip the migrations, so init.rs builds the same
    /// collection and indexes from the same spec.
    #[test]
    fn init_builds_the_notification_prefs_schema_from_the_shared_spec() {
        let init = shipping(INIT);
        for needle in [
            "db.create_collection(NOTIFICATION_PREFS_COLLECTION)",
            "\"createIndexes\": NOTIFICATION_PREFS_COLLECTION",
            "\"indexes\": notification_prefs_indexes()",
        ] {
            assert!(init.contains(needle), "init.rs must contain {needle}");
        }
    }

    fn stored(json: &str) -> Bson {
        Bson::Array(vec![Bson::Int64(NOW), Bson::String(json.to_string())])
    }

    #[test]
    fn a_row_is_built_only_from_a_stored_non_default_setting() {
        let all = stored(r#"{"server":{"01MIGRATIONSERVER100000000":"all"}}"#);
        let row = notification_prefs_row("U1", &all, NOW).expect("a row");
        assert_eq!(
            row.all_servers,
            vec!["01MIGRATIONSERVER100000000".to_string()]
        );

        // Defaults, junk JSON and the wrong stored shape build nothing
        assert!(notification_prefs_row("U1", &stored("{}"), NOW).is_none());
        assert!(notification_prefs_row(
            "U1",
            &stored(r#"{"server":{},"channel":{},"server_mutes":{},"channel_mutes":{}}"#),
            NOW
        )
        .is_none());
        assert!(notification_prefs_row("U1", &stored("not json"), NOW).is_none());
        assert!(notification_prefs_row("U1", &Bson::String("{}".to_string()), NOW).is_none());
        assert!(notification_prefs_row(
            "U1",
            &Bson::Array(vec![Bson::Int64(NOW), Bson::Int32(1)]),
            NOW
        )
        .is_none());
    }

    /// The backfill builds a row for each stored non-default setting and
    /// nothing else, and a second run writes the same rows. Controls: the
    /// `$exists` filter dropped (still no row for U-NONE: it has no key),
    /// the default filter dropped (U-DEFAULT gets a row).
    #[tokio::test]
    async fn the_backfill_builds_rows_from_user_settings() {
        let db = crate::DatabaseInfo::Test("migration_rev89_notify_prefs".to_string())
            .connect()
            .await
            .expect("Database connection failed.");
        db.drop_database().await;
        let guard = crate::test_teardown::TestDatabaseGuard::arm(&db).await;

        {
            #[allow(irrefutable_let_patterns)]
            let Database::MongoDb(mongo) = db.clone() else {
                // The migration scripts are MongoDB-only.
                db.drop_database().await;
                guard.disarm();
                return;
            };

            mongo
                .col::<Document>("user_settings")
                .insert_many(vec![
                    doc! {
                        "_id": "U-ALL",
                        "notifications": [NOW, r#"{"server":{"01MIGRATIONSERVER100000000":"all"},"channel":{"01MIGRATIONCHANNEL10000000":"mention"}}"#],
                        "theme": [NOW, "{}"],
                    },
                    doc! {
                        "_id": "U-MUTED",
                        "notifications": [NOW, r#"{"server_mutes":{"01MIGRATIONSERVER100000000":{}}}"#],
                    },
                    doc! { "_id": "U-DEFAULT", "notifications": [NOW, "{}"] },
                    doc! { "_id": "U-JUNK", "notifications": [NOW, "{oops"] },
                    doc! { "_id": "U-NONE", "theme": [NOW, "{}"] },
                ])
                .await
                .expect("seed user_settings");

            for _ in 0..2 {
                let written = backfill_notification_prefs(&mongo, NOW)
                    .await
                    .expect("backfill");
                assert_eq!(written, (2, 0), "U-ALL and U-MUTED only, nothing skipped");
            }

            let rows = db
                .fetch_notification_prefs(&[
                    "U-ALL".to_string(),
                    "U-MUTED".to_string(),
                    "U-DEFAULT".to_string(),
                    "U-JUNK".to_string(),
                    "U-NONE".to_string(),
                ])
                .await
                .expect("fetch");
            let mut ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
            ids.sort_unstable();
            assert_eq!(ids, ["U-ALL", "U-MUTED"]);

            let all = rows.iter().find(|row| row.id == "U-ALL").expect("U-ALL");
            assert_eq!(
                all.all_servers,
                vec!["01MIGRATIONSERVER100000000".to_string()]
            );
            assert_eq!(
                all.channel.get("01MIGRATIONCHANNEL10000000"),
                Some(&NotifyLevel::Mention)
            );

            let candidates = db
                .fetch_notify_all_candidates(
                    Some("01MIGRATIONSERVER100000000"),
                    &["01MIGRATIONCHANNEL90000000".to_string()],
                )
                .await
                .expect("candidates");
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].id, "U-ALL");

            assert_eq!(
                mongo
                    .col::<Document>("notification_prefs")
                    .count_documents(doc! {})
                    .await
                    .expect("count"),
                2
            );
        }

        db.drop_database().await;
        guard.disarm();
    }
}
