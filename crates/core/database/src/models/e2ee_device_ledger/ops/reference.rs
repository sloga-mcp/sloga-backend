use std::collections::hash_map::Entry;

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{E2EEDeviceLedger, E2EEDeviceLedgerStatement, ReferenceDb};

use super::AbstractE2EEDeviceLedgers;

/// A copy of the ledger's head fields with the given statements
fn with_statements(
    ledger: &E2EEDeviceLedger,
    statements: Vec<E2EEDeviceLedgerStatement>,
) -> E2EEDeviceLedger {
    E2EEDeviceLedger {
        id: ledger.id.clone(),
        root: ledger.root.clone(),
        seq: ledger.seq,
        head_hash: ledger.head_hash.clone(),
        statements,
        updated_at: ledger.updated_at,
    }
}

/// Each fn takes the `e2ee_device_ledgers` lock alone, once, and never holds
/// it together with another.
#[async_trait]
impl AbstractE2EEDeviceLedgers for ReferenceDb {
    /// Checked and written under the lock; an existing ledger is left alone
    async fn insert_e2ee_device_ledger(&self, ledger: &E2EEDeviceLedger) -> Result<bool> {
        let mut ledgers = self.e2ee_device_ledgers.lock().await;
        match ledgers.entry(ledger.id.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(ledger.clone());
                Ok(true)
            }
            Entry::Occupied(_) => Ok(false),
        }
    }

    /// Checked and written under the lock, matching Mongo's filtered update:
    /// the statement is added only to a ledger with this root whose newest
    /// statement has the sequence number just below and the hash `prev_hash`
    async fn append_e2ee_device_ledger(
        &self,
        user_id: &str,
        root: &str,
        prev_hash: &str,
        statement: &E2EEDeviceLedgerStatement,
    ) -> Result<bool> {
        // A first statement is inserted, never appended
        if statement.seq < 2 {
            return Ok(false);
        }
        let Some(stored_seq) = statement.seq.checked_sub(1) else {
            return Ok(false);
        };

        let mut ledgers = self.e2ee_device_ledgers.lock().await;
        let Some(ledger) = ledgers.get_mut(user_id) else {
            return Ok(false);
        };
        if ledger.root.as_str() != root
            || ledger.seq != stored_seq
            || ledger.head_hash.as_str() != prev_hash
        {
            return Ok(false);
        }

        ledger.statements.push(statement.clone());
        ledger.seq = statement.seq;
        ledger.head_hash = statement.hash.clone();
        // Whole milliseconds, as the stored form keeps
        ledger.updated_at =
            Timestamp::from_unix_timestamp_ms(Timestamp::now_utc().to_unix_timestamp_ms());
        Ok(true)
    }

    /// The ledger with only its newest statement
    async fn fetch_e2ee_device_ledger_head(
        &self,
        user_id: &str,
    ) -> Result<Option<E2EEDeviceLedger>> {
        let ledgers = self.e2ee_device_ledgers.lock().await;
        Ok(ledgers.get(user_id).map(|ledger| {
            let newest: Vec<E2EEDeviceLedgerStatement> =
                ledger.statements.last().cloned().into_iter().collect();
            with_statements(ledger, newest)
        }))
    }

    /// The ledger with at most `limit` statements, the first of them the one
    /// with sequence number `from_seq`. A `from_seq` of 0 means 1 and a
    /// `limit` of 0 means 1. A `from_seq` above the stored sequence number
    /// gives an empty list.
    async fn fetch_e2ee_device_ledger_range(
        &self,
        user_id: &str,
        from_seq: u32,
        limit: u32,
    ) -> Result<Option<E2EEDeviceLedger>> {
        // Statement `k` sits at index `k - 1`
        let skip = usize::try_from(from_seq.max(1).saturating_sub(1));
        let take = usize::try_from(limit.max(1));

        let ledgers = self.e2ee_device_ledgers.lock().await;
        Ok(ledgers.get(user_id).map(|ledger| {
            let statements: Vec<E2EEDeviceLedgerStatement> = match (skip, take) {
                (Ok(skip), Ok(take)) => ledger
                    .statements
                    .iter()
                    .skip(skip)
                    .take(take)
                    .cloned()
                    .collect(),
                // A count that does not fit is more than any list holds
                (Ok(skip), Err(_)) => ledger.statements.iter().skip(skip).cloned().collect(),
                // An index that does not fit is past the end of any list
                (Err(_), _) => Vec::new(),
            };
            with_statements(ledger, statements)
        }))
    }

    async fn delete_first_e2ee_device_ledger(&self, user_id: &str, root: &str) -> Result<bool> {
        let mut ledgers = self.e2ee_device_ledgers.lock().await;
        let is_first = ledgers
            .get(user_id)
            .is_some_and(|ledger| ledger.root.as_str() == root && ledger.seq == 1);
        if is_first {
            ledgers.remove(user_id);
        }

        Ok(is_first)
    }

    async fn delete_e2ee_device_ledger(&self, user_id: &str) -> Result<()> {
        let mut ledgers = self.e2ee_device_ledgers.lock().await;
        ledgers.remove(user_id);
        Ok(())
    }
}
