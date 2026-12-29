//! Caltrop handshake core.
//!
//! Caltrop keeps HTTP and QUIC and replaces only the TLS handshake, with
//! tiers that spread key exchange and server authentication across unrelated
//! mathematical families. This crate holds everything that does not touch the
//! network: algorithms, the shared-secret combiner, the key schedule,
//! certificates and landmark Merkle Tree Certificates, wire messages and the
//! client and server state machines. A transport (QUIC through quinn, or the
//! in-memory driver used in tests) moves the bytes and applies packet
//! protection with the secrets this crate exports.

#![forbid(unsafe_code)]

pub mod alg;
pub mod batch;
pub mod codec;
pub mod combiner;
pub mod drill;
pub mod error;
pub mod handshake;
pub mod hash;
pub mod ledger;
pub mod messages;
pub mod mtc;
pub mod pin;
pub mod pki;
pub mod provenance;
pub mod schedule;
pub mod stats;
pub mod testing;

pub use caltrop_params as params;
pub use caltrop_params::TierId;
pub use error::{Error, Result, Severity};
pub use handshake::{plan, Client, ClientConfig, Output, Server, ServerConfig, Session};
