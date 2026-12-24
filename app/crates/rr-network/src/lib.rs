//! Cross-network connectivity for Rivals Revive powered by `iroh`: `QUIC` P2P,
//! automatic NAT hole-punching, `DERP` relay fallback (`--relay-only`), loopback
//! bridge (`127.0.0.1`), and latency probes (`60s` interval with manual refresh).

#![forbid(unsafe_code)]

pub mod bridge;
pub mod endpoint;
pub mod error;
pub mod identity;
pub mod latency;
pub mod route;

pub use bridge::{
    BROADCAST_SLOT, BlazePeerRegistry, BoundBridgeAddrs, BridgePorts, ClientBridgeConfig,
    ClientLoopbackBridge, ControlRpcFuture, ControlRpcHandler, ControlRpcOutcome, GameplayDatagram,
    HOST_SLOT, HostConnectionDemux, HostDemuxConfig, HostUpstreamTargets, MAX_CONTROL_RPC_BYTES,
    PeerControlContext, PeerMeshRouter, StreamHeader, TunnelChannel, read_framed_message,
    write_framed_message, write_stream_header,
};

pub use endpoint::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_ONLINE_TIMEOUT, DEFAULT_RECONNECT_BASE_DELAY,
    DEFAULT_RECONNECT_MAX_ATTEMPTS, IrohNode, IrohNodeConfig, IrohRelaySetting,
};
pub use error::NetworkError;
pub use identity::{
    IROH_KEY_CONTEXT, IROH_KEY_FILENAME, endpoint_addr_from_info, format_endpoint_id,
    generate_secret_key, load_or_generate_secret_key, parse_endpoint_id,
};
pub use iroh::EndpointAddr;
pub use iroh::endpoint::Connection as IrohConnection;
pub use latency::{
    BatchPingConfig, DEFAULT_BATCH_CONCURRENCY, DEFAULT_PING_INTERVAL, DEFAULT_PING_TIMEOUT,
    HostPingConfig, HostPingMonitor, PingSample, PingStatus, ServerPingResult,
    measure_batch_parallel, ping_public_servers, probe_connection_rtt, probe_endpoint_addr,
    probe_endpoint_info,
};
pub use route::{RouteKind, RouteSnapshot, classify_connection_route};

#[cfg(test)]
mod tests {
    #[test]
    fn network_alpn_is_available() {
        assert_eq!(rr_api_types::IROH_ALPN, b"rivals-revive/1");
        assert_eq!(rr_core::APP_LICENSE, "MPL-2.0");
    }
}
