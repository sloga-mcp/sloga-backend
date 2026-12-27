//! Sloga TV: the rules shared by the API and the background worker for home
//! media servers linked to Sloga
//!
//! - [`codes`]: pairing codes, secrets and their hashes
//! - [`keys`]: a server's public key and the messages it signs
//! - [`csr`]: what a certificate request may contain
//! - [`address`]: public addresses, names and allowed ports
//! - [`standing`]: whether a person's account is in use, suspended or leaving
//! - [`limits`]: how much an account may use
//! - [`desired`]: who may watch on a server, and which devices are signed out
//! - [`wanted`]: whether a server should have an address and a certificate
//! - [`dns`]: address records and certificate proofs at the DNS provider
//! - [`probe`]: the outside check, whether a server can be reached
//! - [`acme`]: certificates from an ACME authority
//! - [`acme_account`]: the account they are ordered with
//! - `sim` (feature `simulator`): a home server for tests

pub mod acme;
pub mod acme_account;
pub mod address;
pub mod codes;
pub mod csr;
pub mod desired;
pub mod dns;
pub mod keys;
pub mod limits;
pub mod probe;
#[cfg(feature = "simulator")]
pub mod sim;
pub mod standing;
#[cfg(test)]
mod testing;
pub mod wanted;
