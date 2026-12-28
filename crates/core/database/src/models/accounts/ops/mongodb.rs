use crate::{
    AbstractAccounts, Account, DeletionInfo, EmailVerification, Lockout, MongoDb, PasswordReset,
    Totp,
};
use bson::{to_bson, to_document, Bson, Document};
use iso8601_timestamp::{Duration, Timestamp};
#[cfg(any(test, feature = "test-fixtures"))]
use mongodb::options::UpdateOptions;
use mongodb::options::{
    Collation, CollationStrength, FindOneAndUpdateOptions, FindOneOptions, ReturnDocument,
};
use revolt_result::Result;

const COL: &str = "accounts";

/// Serialise a timestamp the way `to_document` stores it: an ISO string,
/// which is the type the lockout filter compares against
fn timestamp_bson(at: Timestamp) -> Result<Bson> {
    to_bson(&at).map_err(|_| create_database_error!("to_bson", COL))
}

/// Update pipeline that counts one failed attempt
///
/// Stage 1 adds one to the count; a missing or null lockout counts as 0.
/// Stage 2 sets the expiry from the new count and keeps the stored expiry
/// when that count does not lock. The times are computed here, never with
/// `$$NOW`: a BSON date never compares to the stored strings, so the account
/// would stay locked forever.
fn lockout_attempt_pipeline(now: Timestamp) -> Result<Vec<Document>> {
    let one_minute = timestamp_bson(now + Duration::minutes(1))?;
    let five_minutes = timestamp_bson(now + Duration::minutes(5))?;
    let one_hour = timestamp_bson(now + Duration::hours(1))?;

    Ok(vec![
        doc! {
            "$set": {
                "lockout.attempts": {
                    "$add": [{ "$ifNull": ["$lockout.attempts", 0_i32] }, 1_i32]
                }
            }
        },
        doc! {
            "$set": {
                "lockout.expiry": {
                    "$switch": {
                        "branches": [
                            {
                                "case": { "$gte": ["$lockout.attempts", 5_i32] },
                                "then": one_hour
                            },
                            {
                                "case": { "$eq": ["$lockout.attempts", 4_i32] },
                                "then": five_minutes
                            },
                            {
                                "case": { "$eq": ["$lockout.attempts", 3_i32] },
                                "then": one_minute
                            }
                        ],
                        "default": { "$ifNull": ["$lockout.expiry", null] }
                    }
                }
            }
        },
    ])
}

fn return_after() -> FindOneAndUpdateOptions {
    FindOneAndUpdateOptions::builder()
        .return_document(ReturnDocument::After)
        .build()
}

/// Whether a write was refused by a unique index
fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    matches!(
        *error.kind,
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(
            ref write_error,
        )) if write_error.code == 11000
    )
}

/// The collation of the unique `email` and `email_normalised` indexes
fn email_collation() -> Collation {
    Collation::builder()
        .locale("en")
        .strength(CollationStrength::Secondary)
        .build()
}

/// `$set` the given fields of one account, and nothing else
async fn set_account_fields(db: &MongoDb, id: &str, fields: Document) -> Result<()> {
    update_account(db, id, doc! { "$set": fields }).await
}

/// Apply one update to one account; `UnknownUser` if it does not exist
async fn update_account(db: &MongoDb, id: &str, update: Document) -> Result<()> {
    let result = db
        .col::<Account>(COL)
        .update_one(doc! { "_id": id }, update)
        .await
        .map_err(|_| create_database_error!("update_one", COL))?;

    if result.matched_count == 0 {
        Err(create_error!(UnknownUser))
    } else {
        Ok(())
    }
}

/// Apply one update to the account the filter matches, and say whether one
/// matched. Never an upsert: a filter that matches nothing writes nothing.
async fn update_where(db: &MongoDb, filter: Document, update: Document) -> Result<bool> {
    db.col::<Document>(COL)
        .update_one(filter, update)
        .await
        .map(|result| result.matched_count == 1)
        .map_err(|_| create_database_error!("update_one", COL))
}

/// `Verified` as `to_document` stores it
fn verified_bson() -> Result<Bson> {
    to_bson(&EmailVerification::Verified).map_err(|_| create_database_error!("to_bson", COL))
}

/// Give an account that waits for its first verification to a provider
/// sign-in. `own` is the key this provider's id is stored under, `other` the
/// key of the other provider's.
async fn claim_pending_account(
    db: &MongoDb,
    id: &str,
    own: &str,
    other: &str,
    provider_id: &str,
    random_hash: &str,
) -> Result<Account> {
    // Every condition is in the filter, so an account that was verified,
    // linked or deleted since it was read matches nothing. `null` matches a
    // row with no such key and one that stores an explicit null, and each
    // `$ne` matches a row with no such key.
    let mut filter = doc! {
        "_id": id,
        "verification.status": "Pending",
        "mfa.totp_token.status": { "$ne": "Enabled" },
        "deletion.status": { "$ne": "Deleted" }
    };
    filter.insert(own, doc! { "$in": [Bson::Null, provider_id] });
    filter.insert(other, Bson::Null);

    let mut fields = doc! {
        "verification": verified_bson()?,
        "password": random_hash,
        "password_absent": true,
        "password_reset": Bson::Null
    };
    fields.insert(own, provider_id);

    db.col::<Account>(COL)
        .find_one_and_update(filter, doc! { "$set": fields })
        .with_options(return_after())
        .await
        .map_err(|_| create_database_error!("find_one_and_update", COL))?
        .ok_or_else(|| create_error!(UnknownUser))
}

#[async_trait]
impl AbstractAccounts for MongoDb {
    /// Find account by id
    async fn fetch_account(&self, id: &str) -> Result<Account> {
        query!(self, find_one_by_id, COL, id)?.ok_or_else(|| create_error!(UnknownUser))
    }

    /// Find account by normalised email
    async fn fetch_account_by_normalised_email(
        &self,
        normalised_email: &str,
    ) -> Result<Option<Account>> {
        query!(
            self,
            find_one_with_options,
            COL,
            doc! {
                "email_normalised": normalised_email
            },
            FindOneOptions::builder()
                .collation(
                    Collation::builder()
                        .locale("en")
                        .strength(CollationStrength::Secondary)
                        .build(),
                )
                .build()
        )
    }

    /// Find account by linked Google account id
    async fn fetch_account_by_google_id(&self, google_id: &str) -> Result<Option<Account>> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "google_id": google_id
            }
        )
    }

    /// Find account by linked Apple user id
    async fn fetch_account_by_apple_id(&self, apple_id: &str) -> Result<Option<Account>> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "apple_id": apple_id
            }
        )
    }

    /// Find account with active pending email verification
    async fn fetch_account_with_email_verification(&self, token: &str) -> Result<Account> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "verification.token": token,
                "verification.expiry": {
                    "$gte": to_bson(&Timestamp::now_utc()).unwrap()
                }
            }
        )?
        .ok_or_else(|| create_error!(InvalidToken))
    }

    /// Find account with active password reset
    async fn fetch_account_with_password_reset(&self, token: &str) -> Result<Account> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "password_reset.token": token,
                "password_reset.expiry": {
                    "$gte": to_bson(&Timestamp::now_utc()).unwrap()
                }
            }
        )?
        .ok_or_else(|| create_error!(InvalidToken))
    }

    /// Find account with active deletion token
    async fn fetch_account_with_deletion_token(&self, token: &str) -> Result<Account> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "deletion.token": token,
                "deletion.expiry": {
                    "$gte": to_bson(&Timestamp::now_utc()).unwrap()
                }
            }
        )?
        .ok_or_else(|| create_error!(InvalidToken))
    }

    /// Find accounts which are due to be deleted
    async fn fetch_accounts_due_for_deletion(&self) -> Result<Vec<Account>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "deletion.status": "Scheduled",
                "deletion.after": {
                    "$lte": to_bson(&Timestamp::now_utc()).unwrap()
                }
            }
        )
    }

    // Save account
    #[cfg(any(test, feature = "test-fixtures"))]
    async fn save_account(&self, account: &Account) -> Result<()> {
        let mut document =
            to_document(account).map_err(|_| create_database_error!("to_document", COL))?;

        // Lockout is written only through the lockout ops, so a stale
        // whole-document save cannot reset the counter
        document.remove("lockout");

        // Deletion is written only through the deletion ops, so a stale
        // whole-document save cannot cancel or revive a deletion. An insert
        // stores none.
        document.remove("deletion");

        // A copy that says "no email" never writes the email fields of a row
        // that exists: it may have been loaded before the first-email op
        // gave the account its address, and would put the stand-in back. An
        // insert still stores them.
        let mut update = Document::new();
        if account.email_absent {
            let mut on_insert = Document::new();
            for key in ["email", "email_normalised", "email_absent"] {
                if let Some(value) = document.remove(key) {
                    on_insert.insert(key, value);
                }
            }
            update.insert("$setOnInsert", on_insert);
        }
        update.insert("$set", document);

        self.col::<Account>(COL)
            .update_one(
                doc! {
                    "_id": &account.id
                },
                update,
            )
            .with_options(UpdateOptions::builder().upsert(true).build())
            .await
            .map_err(|_| create_database_error!("find_one", COL))
            .map(|_| ())
    }

    /// Overwrite the deletion state, and nothing else
    async fn set_account_deletion(&self, id: &str, deletion: Option<DeletionInfo>) -> Result<()> {
        let update = match deletion {
            Some(deletion) => {
                let deletion =
                    to_bson(&deletion).map_err(|_| create_database_error!("to_bson", COL))?;
                doc! { "$set": { "deletion": deletion } }
            }
            None => doc! { "$unset": { "deletion": "" } },
        };

        update_account(self, id, update).await
    }

    /// Atomically store a new deletion request
    async fn request_account_deletion(&self, id: &str, deletion: DeletionInfo) -> Result<()> {
        let deletion = to_bson(&deletion).map_err(|_| create_database_error!("to_bson", COL))?;

        // Every condition is in the filter, so a request landing after a
        // confirm's claim (Scheduled and disabled in one write) matches
        // nothing. The null arm also matches a key stored as an explicit
        // null, which whole-document saves wrote before `save_account`
        // stopped writing `deletion`.
        let result = self
            .col::<Account>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "disabled": {
                        "$ne": true
                    },
                    "$or": [
                        { "deletion": { "$exists": false } },
                        { "deletion": null },
                        { "deletion.status": "WaitingForVerification" }
                    ]
                },
                doc! {
                    "$set": {
                        "deletion": deletion
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))?;

        // A missing account cannot be told apart from a refused one here
        if result.matched_count == 0 {
            Err(create_error!(InvalidOperation))
        } else {
            Ok(())
        }
    }

    /// Atomically confirm a pending deletion
    async fn claim_account_deletion(&self, token: &str) -> Result<Account> {
        let now = Timestamp::now_utc();
        let scheduled = to_bson(&DeletionInfo::Scheduled { after: now })
            .map_err(|_| create_database_error!("to_bson", COL))?;

        // Every condition is in the filter, so a second claim, a racing
        // cancel or an expired token matches nothing. The expiry compares
        // ISO strings, as `fetch_account_with_deletion_token` does.
        self.col::<Account>(COL)
            .find_one_and_update(
                doc! {
                    "deletion.status": "WaitingForVerification",
                    "deletion.token": token,
                    "deletion.expiry": {
                        "$gte": timestamp_bson(now)?
                    },
                    "disabled": {
                        "$ne": true
                    }
                },
                doc! {
                    "$set": {
                        "deletion": scheduled,
                        "disabled": true
                    }
                },
            )
            .with_options(return_after())
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))?
            .ok_or_else(|| create_error!(InvalidToken))
    }

    /// Atomically cancel a pending deletion
    async fn cancel_account_deletion(&self, account_id: &str) -> Result<Option<DeletionInfo>> {
        // Conditional on the status, so a claimed (Scheduled) or Deleted
        // account is never touched
        let previous = self
            .col::<Account>(COL)
            .find_one_and_update(
                doc! {
                    "_id": account_id,
                    "deletion.status": "WaitingForVerification"
                },
                doc! {
                    "$unset": {
                        "deletion": ""
                    }
                },
            )
            .with_options(
                FindOneAndUpdateOptions::builder()
                    .return_document(ReturnDocument::Before)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))?;

        Ok(previous.and_then(|account| account.deletion))
    }

    /// Remove the linked Google and Apple ids, and nothing else
    async fn unlink_account_oauth(&self, id: &str) -> Result<()> {
        // `$unset`: `save_account` leaves a `None` id out of its `$set`
        // (`skip_serializing_if`), so it can never clear one. Matching (not
        // modifying) is the success test, so an account with neither id is
        // `Ok` and a retry is harmless.
        update_account(
            self,
            id,
            doc! {
                "$unset": {
                    "google_id": "",
                    "apple_id": ""
                }
            },
        )
        .await
    }

    /// Atomically count one failed attempt, with no lock check
    async fn bump_lockout_count(&self, id: &str) -> Result<Account> {
        self.col::<Account>(COL)
            .find_one_and_update(
                doc! {
                    "_id": id
                },
                lockout_attempt_pipeline(Timestamp::now_utc())?,
            )
            .with_options(return_after())
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))?
            .ok_or_else(|| create_error!(UnknownUser))
    }

    /// Atomically reserve one attempt on an account that is not locked
    async fn reserve_lockout_attempt(&self, id: &str) -> Result<Account> {
        let now = Timestamp::now_utc();
        let now_bson = timestamp_bson(now)?;

        // The null arm matches a missing lockout, `lockout: null` and
        // `expiry: null`. A locked account matches nothing and is left as it
        // is, so a refused attempt never extends the lockout.
        self.col::<Account>(COL)
            .find_one_and_update(
                doc! {
                    "_id": id,
                    "$or": [
                        { "lockout.expiry": null },
                        { "lockout.expiry": { "$lte": now_bson } }
                    ]
                },
                lockout_attempt_pipeline(now)?,
            )
            .with_options(return_after())
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))?
            .ok_or_else(|| create_error!(LockedOut))
    }

    /// Overwrite the lockout, and nothing else
    async fn set_lockout(&self, id: &str, lockout: Option<Lockout>) -> Result<()> {
        let lockout = to_bson(&lockout).map_err(|_| create_database_error!("to_bson", COL))?;
        set_account_fields(self, id, doc! { "lockout": lockout }).await
    }

    /// Atomically remove one recovery code
    async fn consume_recovery_code(&self, id: &str, code: &str) -> Result<()> {
        // The code is in the filter, so of two racing requests only one can
        // match and modify the document
        let result = self
            .col::<Account>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "mfa.recovery_codes": code
                },
                doc! {
                    "$pull": {
                        "mfa.recovery_codes": code
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))?;

        if result.modified_count == 1 {
            Ok(())
        } else {
            Err(create_error!(InvalidToken))
        }
    }

    /// Overwrite the password reset, and nothing else
    async fn set_password_reset(&self, id: &str, reset: Option<PasswordReset>) -> Result<()> {
        let reset = to_bson(&reset).map_err(|_| create_database_error!("to_bson", COL))?;
        set_account_fields(self, id, doc! { "password_reset": reset }).await
    }

    /// Overwrite the email verification, and nothing else
    async fn set_email_verification(
        &self,
        id: &str,
        verification: &EmailVerification,
    ) -> Result<()> {
        let verification =
            to_bson(verification).map_err(|_| create_database_error!("to_bson", COL))?;
        set_account_fields(self, id, doc! { "verification": verification }).await
    }

    /// Atomically give an account that has no email its first address
    async fn set_account_email_if_absent(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool> {
        // Looked up first so the common refusal is not a failed write, and
        // so a database without the indexes still refuses. It is the unique
        // indexes, in the write below, that settle two requests racing for
        // one address.
        let holder = self
            .col::<Document>(COL)
            .find_one(doc! {
                "_id": { "$ne": id },
                "$or": [
                    { "email": email },
                    { "email_normalised": email_normalised }
                ]
            })
            .with_options(
                FindOneOptions::builder()
                    .collation(email_collation())
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_one", COL))?;

        if holder.is_some() {
            return Ok(false);
        }

        // Every condition is in the filter: an account that gained an email
        // or was deleted since it was read matches nothing. `$ne` also
        // matches an account with no `deletion` key.
        let result = self
            .col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "email_absent": true,
                    "deletion.status": { "$ne": "Deleted" }
                },
                doc! {
                    "$set": {
                        "email": email,
                        "email_normalised": email_normalised,
                        "email_absent": false
                    }
                },
            )
            .await;

        match result {
            Ok(result) => Ok(result.matched_count == 1),
            // Another account took the address between the lookup and here
            Err(error) if is_duplicate_key(&error) => Ok(false),
            Err(_) => Err(create_database_error!("update_one", COL)),
        }
    }

    /// Undo a failed sign-up: remove the account row it just inserted
    async fn rollback_signup_account(&self, id: &str) -> Result<bool> {
        // `password_absent` is in the filter, so this can never remove an
        // account that has a password
        self.col::<Document>(COL)
            .delete_one(doc! {
                "_id": id,
                "password_absent": true
            })
            .await
            .map(|result| result.deleted_count == 1)
            .map_err(|_| create_database_error!("delete_one", COL))
    }

    /// Atomically turn a guest's account into a full one
    async fn upgrade_guest_account(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
        password_hash: &str,
    ) -> Result<bool> {
        let verified = to_bson(&EmailVerification::Verified)
            .map_err(|_| create_database_error!("to_bson", COL))?;

        // As in `set_account_email_if_absent`: looked up first so the common
        // refusal is not a failed write, and so a database without the
        // indexes still refuses. It is the unique indexes, in the write
        // below, that settle two requests racing for one address.
        let holder = self
            .col::<Document>(COL)
            .find_one(doc! {
                "_id": { "$ne": id },
                "$or": [
                    { "email": email },
                    { "email_normalised": email_normalised }
                ]
            })
            .with_options(
                FindOneOptions::builder()
                    .collation(email_collation())
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_one", COL))?;

        if holder.is_some() {
            return Ok(false);
        }

        // Every condition is in the filter: an account that gained an email
        // or a password, was disabled or was handed to deletion since it
        // was read matches nothing. `null` matches an account with no
        // `deletion` key and one that stores an explicit null, and no
        // deletion in any state.
        let result = self
            .col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "email_absent": true,
                    "password_absent": true,
                    "disabled": { "$ne": true },
                    "deletion": null
                },
                doc! {
                    "$set": {
                        "email": email,
                        "email_normalised": email_normalised,
                        "email_absent": false,
                        "password": password_hash,
                        "password_absent": false,
                        "verification": verified
                    }
                },
            )
            .await;

        match result {
            Ok(result) => Ok(result.matched_count == 1),
            // Another account took the address between the lookup and here
            Err(error) if is_duplicate_key(&error) => Ok(false),
            Err(_) => Err(create_database_error!("update_one", COL)),
        }
    }

    /// Remove a guest's account row
    async fn delete_guest_account(&self, id: &str) -> Result<bool> {
        // Both flags are in the filter, so this can never remove an account
        // that has a password or an email
        self.col::<Document>(COL)
            .delete_one(doc! {
                "_id": id,
                "password_absent": true,
                "email_absent": true
            })
            .await
            .map(|result| result.deleted_count == 1)
            .map_err(|_| create_database_error!("delete_one", COL))
    }

    /// Insert a new account; an id or an address that is taken is an error
    async fn insert_account(&self, account: &Account) -> Result<()> {
        let mut document =
            to_document(account).map_err(|_| create_database_error!("to_document", COL))?;

        // As an insert through `save_account`: lockout and deletion are
        // written only through their own ops, so a new row stores neither
        document.remove("lockout");
        document.remove("deletion");

        // A plain insert, so an id that exists is refused by the `_id`
        // index and the row it names is left as it was
        self.col::<Document>(COL)
            .insert_one(document)
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("insert_one", COL))
    }

    /// Replace the password, if the stored hash is still the expected one
    async fn replace_account_password(
        &self,
        id: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool> {
        // The hash the caller checked is in the filter, so a request that
        // read the account before another change matches nothing. `$ne`
        // also matches a row stored before the flag existed.
        update_where(
            self,
            doc! {
                "_id": id,
                "password": expected_hash,
                "password_absent": { "$ne": true }
            },
            doc! {
                "$set": {
                    "password": new_hash,
                    "password_absent": false
                }
            },
        )
        .await
    }

    /// Give an account that has no usable password its first one
    async fn set_first_account_password(&self, id: &str, new_hash: &str) -> Result<bool> {
        // The flag is in the filter, so of two requests only one can set
        // the first password
        update_where(
            self,
            doc! {
                "_id": id,
                "password_absent": true
            },
            doc! {
                "$set": {
                    "password": new_hash,
                    "password_absent": false
                }
            },
        )
        .await
    }

    /// Spend a password reset token: set the password and clear the reset
    async fn complete_password_reset(
        &self,
        id: &str,
        token: &str,
        new_hash: &str,
        now: Timestamp,
    ) -> Result<bool> {
        // The token and its expiry are in the filter and the same write
        // clears the reset, so a token is spent once however many requests
        // race for it. The expiry compares ISO strings, as
        // `fetch_account_with_password_reset` does. The cleared reset is
        // stored as a null, as `set_password_reset` stores `None`.
        update_where(
            self,
            doc! {
                "_id": id,
                "password_reset.token": token,
                "password_reset.expiry": { "$gte": timestamp_bson(now)? }
            },
            doc! {
                "$set": {
                    "password": new_hash,
                    "password_absent": false,
                    "password_reset": Bson::Null
                }
            },
        )
        .await
    }

    /// Mark the email verified, if a verification is pending
    async fn verify_account_email_if_pending(&self, id: &str) -> Result<bool> {
        // Only `Pending` is in the filter: a move in progress keeps its
        // token
        update_where(
            self,
            doc! {
                "_id": id,
                "verification.status": "Pending"
            },
            doc! { "$set": { "verification": verified_bson()? } },
        )
        .await
    }

    /// Replace a pending email verification with a new one
    async fn renew_pending_verification(
        &self,
        id: &str,
        verification: &EmailVerification,
    ) -> Result<bool> {
        let verification =
            to_bson(verification).map_err(|_| create_database_error!("to_bson", COL))?;

        // The status is in the filter, so an account verified since it was
        // read is not put back to pending
        update_where(
            self,
            doc! {
                "_id": id,
                "verification.status": "Pending"
            },
            doc! { "$set": { "verification": verification } },
        )
        .await
    }

    /// Start the sign-up of an unverified account over
    async fn reset_pending_signup(
        &self,
        id: &str,
        random_hash: &str,
        verification: &EmailVerification,
    ) -> Result<bool> {
        let verification =
            to_bson(verification).map_err(|_| create_database_error!("to_bson", COL))?;

        // `null` matches a row with no such key and one that stores an
        // explicit null; `$ne` also matches a row with no `totp_token`,
        // which is how a disabled one is stored
        update_where(
            self,
            doc! {
                "_id": id,
                "verification.status": "Pending",
                "google_id": null,
                "apple_id": null,
                "mfa.totp_token.status": { "$ne": "Enabled" }
            },
            doc! {
                "$set": {
                    "password": random_hash,
                    "password_absent": true,
                    "verification": verification,
                    "password_reset": Bson::Null
                }
            },
        )
        .await
    }

    /// Spend a pending email verification token
    async fn confirm_email_verification(&self, id: &str, token: &str) -> Result<bool> {
        // The token is in the filter and the write replaces it, so it is
        // spent once
        update_where(
            self,
            doc! {
                "_id": id,
                "verification.status": "Pending",
                "verification.token": token
            },
            doc! { "$set": { "verification": verified_bson()? } },
        )
        .await
    }

    /// Spend an email move token: store the new address, verified
    async fn confirm_email_move(
        &self,
        id: &str,
        token: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool> {
        // The token is in the filter and the write replaces it, so it is
        // spent once. `$ne` also matches a row stored before the flag
        // existed; an account with no email never moves one.
        let result = self
            .col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "verification.status": "Moving",
                    "verification.token": token,
                    "email_absent": { "$ne": true }
                },
                doc! {
                    "$set": {
                        "email": email,
                        "email_normalised": email_normalised,
                        "verification": verified_bson()?
                    }
                },
            )
            .await;

        match result {
            Ok(result) => Ok(result.matched_count == 1),
            // Another account took the address while the link was out
            Err(error) if is_duplicate_key(&error) => Ok(false),
            Err(_) => Err(create_database_error!("update_one", COL)),
        }
    }

    /// Overwrite the email of an account that has one
    async fn set_account_email(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool> {
        // An account with no email keeps its stand-in: its first address
        // arrives only through `set_account_email_if_absent`. `$ne` also
        // matches a row stored before the flag existed. An address another
        // account holds is refused by the unique indexes and comes back as
        // a database error, as it did from a whole-document save.
        update_where(
            self,
            doc! {
                "_id": id,
                "email_absent": { "$ne": true }
            },
            doc! {
                "$set": {
                    "email": email,
                    "email_normalised": email_normalised
                }
            },
        )
        .await
    }

    /// Store a new pending TOTP secret, unless TOTP is enabled
    async fn begin_totp_setup(&self, id: &str, secret: &str) -> Result<bool> {
        let pending = to_bson(&Totp::Pending {
            secret: secret.to_string(),
        })
        .map_err(|_| create_database_error!("to_bson", COL))?;

        // Refused once TOTP is on, so a request that read the account
        // before it was enabled cannot put it back to pending. `$ne` also
        // matches a row with no `totp_token`, which is how a disabled one
        // is stored.
        update_where(
            self,
            doc! {
                "_id": id,
                "mfa.totp_token.status": { "$ne": "Enabled" }
            },
            doc! { "$set": { "mfa.totp_token": pending } },
        )
        .await
    }

    /// Turn the pending TOTP secret into the enabled one
    async fn enable_totp(&self, id: &str, secret: &str) -> Result<bool> {
        let enabled = to_bson(&Totp::Enabled {
            secret: secret.to_string(),
        })
        .map_err(|_| create_database_error!("to_bson", COL))?;

        // The secret the code was checked against is in the filter, so a
        // setup that was restarted or finished in between matches nothing
        update_where(
            self,
            doc! {
                "_id": id,
                "mfa.totp_token.status": "Pending",
                "mfa.totp_token.secret": secret
            },
            doc! { "$set": { "mfa.totp_token": enabled } },
        )
        .await
    }

    /// Remove TOTP, and nothing else
    async fn disable_totp(&self, id: &str) -> Result<bool> {
        // `$unset`: a disabled TOTP is stored as no key at all
        update_where(
            self,
            doc! { "_id": id },
            doc! { "$unset": { "mfa.totp_token": "" } },
        )
        .await
    }

    /// Overwrite the recovery codes, and nothing else
    async fn set_recovery_codes(&self, id: &str, codes: &[String]) -> Result<bool> {
        // An empty list is stored as no key at all, as a whole-document
        // save stores it
        let update = if codes.is_empty() {
            doc! { "$unset": { "mfa.recovery_codes": "" } }
        } else {
            doc! { "$set": { "mfa.recovery_codes": codes } }
        };

        update_where(self, doc! { "_id": id }, update).await
    }

    /// Overwrite `disabled`; enabling is refused once deletion is confirmed
    async fn set_account_disabled(&self, id: &str, disabled: bool) -> Result<bool> {
        let mut filter = doc! { "_id": id };

        // An account whose deletion is confirmed or done stays disabled
        // until it is purged. `$nin` also matches a row with no deletion,
        // a null one, and one still waiting for its confirmation.
        if !disabled {
            filter.insert("deletion.status", doc! { "$nin": ["Scheduled", "Deleted"] });
        }

        update_where(self, filter, doc! { "$set": { "disabled": disabled } }).await
    }

    /// Store the linked Google account id, and return the stored account
    async fn link_account_google(&self, id: &str, google_id: &str) -> Result<Account> {
        self.col::<Account>(COL)
            .find_one_and_update(
                // `$ne` also matches a row with no deletion, or a null one
                doc! { "_id": id, "deletion.status": { "$ne": "Deleted" } },
                doc! { "$set": { "google_id": google_id } },
            )
            .with_options(return_after())
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))?
            .ok_or_else(|| create_error!(UnknownUser))
    }

    /// Store the linked Apple user id, and return the stored account
    async fn link_account_apple(&self, id: &str, apple_id: &str) -> Result<Account> {
        self.col::<Account>(COL)
            .find_one_and_update(
                // `$ne` also matches a row with no deletion, or a null one
                doc! { "_id": id, "deletion.status": { "$ne": "Deleted" } },
                doc! { "$set": { "apple_id": apple_id } },
            )
            .with_options(return_after())
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))?
            .ok_or_else(|| create_error!(UnknownUser))
    }

    /// Give an unverified account to a Google sign-in
    async fn claim_pending_account_google(
        &self,
        id: &str,
        google_id: &str,
        random_hash: &str,
    ) -> Result<Account> {
        claim_pending_account(self, id, "google_id", "apple_id", google_id, random_hash).await
    }

    /// Give an unverified account to a Sign in with Apple
    async fn claim_pending_account_apple(
        &self,
        id: &str,
        apple_id: &str,
        random_hash: &str,
    ) -> Result<Account> {
        claim_pending_account(self, id, "apple_id", "google_id", apple_id, random_hash).await
    }
}
