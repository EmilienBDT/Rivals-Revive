//! Shared API types and protocol constants for Rivals Revive.
//!
//! This crate intentionally stays pure Rust (`serde` only, no OS or async
//! dependencies) so it compiles identically on Windows, Linux, and
//! `wasm32-unknown-unknown` (Cloudflare Workers).

/// Current REST API version prefix exposed by the Cloudflare Worker.
pub const API_VERSION: &str = "v1";

/// Wire protocol version negotiated between client, host, and Worker.
pub const PROTOCOL_VERSION: u32 = 1;

/// ALPN identifier advertised by `iroh` endpoints for Rivals Revive sessions.
pub const IROH_ALPN: &[u8] = b"rivals-revive/1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_constants_match_contract() {
        assert_eq!(API_VERSION, "v1");
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(IROH_ALPN, b"rivals-revive/1");
    }
}
