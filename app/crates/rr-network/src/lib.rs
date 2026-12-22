//! Cross-network connectivity for Rivals Revive powered by `iroh`: QUIC P2P,
//! automatic NAT hole-punching, DERP relay fallback (`--relay-only`), loopback
//! bridge (`127.0.0.1`), and latency probes (`10s` interval).

#[cfg(test)]
mod tests {
    #[test]
    fn network_alpn_is_available() {
        assert_eq!(rr_api_types::IROH_ALPN, b"rivals-revive/1");
        assert_eq!(rr_core::APP_LICENSE, "MPL-2.0");
    }
}
