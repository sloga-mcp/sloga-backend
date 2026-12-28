mod model;
mod ops;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use ops::AbstractE2EEDeviceLedgers;

pub use model::{
    pack_ledger_statements, E2EEDeviceLedger, E2EEDeviceLedgerStatement, LEDGER_SIGNATURE_LEN,
    MAX_LEDGER_ANSWER_BYTES, MAX_LEDGER_BODY_LEN, MAX_LEDGER_GET_BYTES, MAX_LEDGER_RANGE,
    MAX_LEDGER_TARGETS, MAX_LEDGER_TARGETS_PAIR,
};

/// Statement format and chain checks for device ledgers.
pub mod device_ledger {
    pub use super::model::{
        check_chain, check_genesis, check_next, join_proof_bytes, statement_hash,
        verify_join_proof, Checked, Entry, Held, Kind, Proof, Reject, Statement,
    };
}
