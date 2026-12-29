//! Raw row writes for tests, past the checks of the driver methods: a server
//! made Protected, a channel's row made to follow it, tanks and goals

use crate::{Database, ProtGoal, ProtTank};

/// Store a tank, replacing the row with its id
pub(crate) async fn put_tank(db: &Database, tank: &ProtTank) {
    match db {
        Database::Reference(reference) => {
            reference
                .prot_tanks
                .lock()
                .await
                .insert(tank.id.clone(), tank.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<ProtTank>("prot_tanks")
                .replace_one(bson::doc! { "_id": &tank.id }, tank)
                .upsert(true)
                .await
                .expect("put tank");
        }
    }
}

/// Store a goal, replacing the row with its id
pub(crate) async fn put_goal(db: &Database, goal: &ProtGoal) {
    match db {
        Database::Reference(reference) => {
            reference
                .prot_goals
                .lock()
                .await
                .insert(goal.id.clone(), goal.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<ProtGoal>("prot_goals")
                .replace_one(bson::doc! { "_id": &goal.id }, goal)
                .upsert(true)
                .await
                .expect("put goal");
        }
    }
}

/// Make a stored server a Protected server
pub(crate) async fn protect_server(db: &Database, server_id: &str) {
    match db {
        Database::Reference(reference) => {
            reference
                .servers
                .lock()
                .await
                .get_mut(server_id)
                .expect("the server")
                .protected_mode = true;
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let written = mongo
                .col::<bson::Document>("servers")
                .update_one(
                    bson::doc! { "_id": server_id },
                    bson::doc! { "$set": { "protected_mode": true } },
                )
                .await
                .expect("protect server");
            assert_eq!(written.matched_count, 1);
        }
    }
}

/// Make the stored entitlement of a channel follow its server
pub(crate) async fn scope_entitlement(db: &Database, channel_id: &str) {
    match db {
        Database::Reference(reference) => {
            reference
                .channel_entitlements
                .lock()
                .await
                .values_mut()
                .find(|entitlement| entitlement.channel_id == channel_id)
                .expect("the entitlement")
                .server_scope = true;
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let written = mongo
                .col::<bson::Document>("channel_entitlements")
                .update_one(
                    bson::doc! { "channel_id": channel_id },
                    bson::doc! { "$set": { "server_scope": true } },
                )
                .await
                .expect("scope entitlement");
            assert_eq!(written.matched_count, 1);
        }
    }
}
