//! Local loopback bridge (`127.0.0.1 <-> iroh`): reliable `QUIC` streams for
//! `Redirector`/`Blaze`/`QoS` and unreliable `QUIC` datagrams for `UDP 3659` mesh gameplay.

pub mod client;
pub mod host;
pub mod mux;

pub use client::{BoundBridgeAddrs, BridgePorts, ClientBridgeConfig, ClientLoopbackBridge};
pub use host::{
    BlazePeerRegistry, ControlRpcFuture, ControlRpcHandler, ControlRpcOutcome, HostConnectionDemux,
    HostDemuxConfig, HostUpstreamTargets, PeerControlContext, PeerMeshRouter,
};
pub use mux::{
    BROADCAST_SLOT, DGRAM_MAGIC, DGRAM_VERSION, GAMEPLAY_DGRAM_HEADER_LEN, GameplayDatagram,
    HOST_SLOT, MAX_CONTROL_RPC_BYTES, MAX_QOS_DGRAM_BYTES, MUX_STREAM_VERSION, STREAM_HEADER_LEN,
    StreamHeader, TunnelChannel, pump_tcp_and_quic, read_framed_datagram, read_framed_message,
    read_stream_header, write_framed_datagram, write_framed_message, write_stream_header,
};
