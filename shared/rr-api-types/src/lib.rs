//! Shared API types, validation rules, and protocol constants for Rivals Revive.
//!
//! This crate intentionally stays pure Rust (`serde` only, no OS or async
//! dependencies) so it compiles identically on Windows, Linux, and
//! `wasm32-unknown-unknown` (Cloudflare Workers).

pub mod control;
pub mod error;
pub mod server;
pub mod validation;

pub use control::{
    ClientHandshakePayload, ControlRequest, ControlResponse, MAX_CONTROL_RPC_BYTES, MAX_DLC_ID_LEN,
    MAX_HANDSHAKE_DLCS, WireOnlinePlayer, WireSessionPlayer, WireSessionPreference,
    WireSessionSummary,
};
pub use error::{ApiError, ApiErrorCode, ValidationError};
pub use server::{
    HealthResponse, HeartbeatRequest, HeartbeatResponse, IrohEndpointInfo, JoinPrivateRequest,
    JoinResponse, PublicServersResponse, RegisterServerRequest, RegisterServerResponse,
    ServerEntry, ServerStatus, ServerVisibility,
};
pub use validation::{
    DEFAULT_MAX_PLAYERS, IROH_ENDPOINT_ID_HEX_LEN, MAX_CONFIGURABLE_SERVER_PLAYERS,
    MAX_PASSWORD_LEN, MAX_PLAYER_NAME_LEN, MAX_RELAY_URL_LEN, MAX_SERVER_NAME_LEN,
    MIN_PASSWORD_LEN, MIN_SERVER_NAME_LEN, SESSION_MAX_PLAYERS, exceeds_server_max, is_server_full,
    sanitize_player_name, validate_iroh_endpoint_id, validate_max_players, validate_password,
    validate_relay_url, validate_server_name,
};

/// Current REST API version prefix exposed by the Cloudflare Worker.
pub const API_VERSION: &str = "v1";

/// Wire protocol version negotiated between client, host, and Worker.
pub const PROTOCOL_VERSION: u32 = 1;

/// ALPN identifier advertised by `iroh` endpoints for Rivals Revive sessions.
pub const IROH_ALPN: &[u8] = b"rivals-revive/1";

/// UTF-8 representation of [`IROH_ALPN`] for JSON directory payloads.
pub const IROH_ALPN_STR: &str = "rivals-revive/1";

/// Cadence in seconds between Worker directory calls (host heartbeat & public list refresh).
pub const WORKER_HEARTBEAT_INTERVAL_SECS: u64 = 60;

/// Directory entry TTL in seconds (2.5x heartbeat interval to absorb brief jitter).
pub const DIRECTORY_TTL_SECS: u64 = 150;

/// Cadence in seconds for the hosted-server latency ping shown in the desktop UI (1 minute; also supports manual refresh).
pub const SERVER_PING_INTERVAL_SECS: u64 = 60;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_constants_match_contract() {
        assert_eq!(API_VERSION, "v1");
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(IROH_ALPN, IROH_ALPN_STR.as_bytes());
        assert_eq!(WORKER_HEARTBEAT_INTERVAL_SECS, 60);
        assert_eq!(DIRECTORY_TTL_SECS, 150);
        assert_eq!(SERVER_PING_INTERVAL_SECS, 60);
        const { assert!(DIRECTORY_TTL_SECS > WORKER_HEARTBEAT_INTERVAL_SECS * 2) };
    }
}
