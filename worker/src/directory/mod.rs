//! Lightweight online server directory backed by `SERVERS_KV`.
//!
//! Full directory logic (registration, 1-minute heartbeats/TTL, public listing,
//! and private server lookup).

use crate::http::WorkerError;

/// Returns a standardized `501` [`WorkerError`] for directory routes not yet implemented.
#[must_use]
pub fn handle_unimplemented(endpoint: &str) -> WorkerError {
    WorkerError::NotImplemented(format!("endpoint not yet implemented: {endpoint}"))
}
