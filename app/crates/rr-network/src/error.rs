//! Error types and user-facing diagnostics for `rr-network`.

use std::time::Duration;

/// Errors produced by `iroh` endpoint management, identity storage, and QUIC transport.
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// Failure originating from `rr-core` (paths, ACLs, or secret store).
    #[error("core error: {0}")]
    Core(#[from] rr_core::CoreError),
    /// Operating-system or socket I/O failure.
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Supplied `iroh` `EndpointId` hex string failed validation or parsing.
    #[error("invalid iroh endpoint id: {0}")]
    InvalidEndpointId(String),
    /// Supplied DERP relay URL failed validation or parsing.
    #[error("invalid relay URL: {0}")]
    InvalidRelayUrl(String),
    /// Failed to configure or bind the local `iroh` endpoint.
    #[error("failed to bind iroh endpoint: {0}")]
    BindFailed(String),
    /// Failed to establish a QUIC connection to a remote peer.
    #[error("failed to connect to peer {peer}: {detail}")]
    ConnectFailed {
        /// Target peer identifier or address label.
        peer: String,
        /// Underlying failure details (redacted of secrets).
        detail: String,
    },
    /// Connecting or waiting for online relay status timed out.
    #[error("connection to {peer} timed out after {timeout:?}")]
    ConnectTimeout {
        /// Target peer identifier or relay label.
        peer: String,
        /// Configured timeout duration.
        timeout: Duration,
    },
    /// The `iroh` endpoint stopped accepting incoming connections.
    #[error("iroh endpoint accept loop closed")]
    AcceptClosed,
    /// Remote peer does not support QUIC unreliable datagrams.
    #[error("peer does not support QUIC datagrams")]
    DatagramNotSupported,
    /// Datagram exceeded the peer's negotiated maximum datagram payload size.
    #[error("datagram too large ({len} bytes, max {max})")]
    DatagramTooLarge {
        /// Attempted payload length in bytes.
        len: usize,
        /// Maximum supported payload size in bytes.
        max: usize,
    },
    /// Sending or receiving a QUIC datagram failed.
    #[error("QUIC datagram error: {0}")]
    Datagram(String),
    /// Opening, reading, or writing a reliable QUIC stream failed.
    #[error("QUIC stream error: {0}")]
    Stream(String),
    /// Stored local `iroh` `SecretKey` had an unexpected format or length.
    #[error("corrupt iroh secret key: {0}")]
    KeyCorrupt(String),
}

impl NetworkError {
    /// Returns a concise, actionable diagnostic message safe to display in logs or UI.
    #[must_use]
    pub fn user_diagnostic(&self) -> String {
        match self {
            Self::InvalidEndpointId(_) => {
                "Invalid server identifier. Refresh the server list and try again.".to_owned()
            }
            Self::InvalidRelayUrl(_) => {
                "Invalid relay server URL configured in network settings.".to_owned()
            }
            Self::BindFailed(detail) => {
                format!("Could not start the local iroh network endpoint: {detail}")
            }
            Self::ConnectFailed { peer, detail } => {
                format!("Could not reach host {peer} ({detail}). Check firewall and internet access.")
            }
            Self::ConnectTimeout { peer, timeout } => {
                format!(
                    "Timed out reaching {peer} after {} ms. The host may be offline or behind a restrictive network.",
                    timeout.as_millis()
                )
            }
            Self::AcceptClosed => "The local network endpoint has stopped.".to_owned(),
            Self::DatagramNotSupported => {
                "The remote host does not support QUIC datagrams required for gameplay traffic."
                    .to_owned()
            }
            Self::DatagramTooLarge { len, max } => {
                format!("Gameplay packet too large ({len} bytes, limit {max} bytes).")
            }
            Self::Datagram(detail) => format!("Gameplay datagram transport error: {detail}"),
            Self::Stream(detail) => format!("Control stream transport error: {detail}"),
            Self::KeyCorrupt(_) => {
                "The stored local network identity key is invalid. Delete or regenerate it to continue."
                    .to_owned()
            }
            Self::Core(err) => format!("Local storage error: {err}"),
            Self::Io(err) => format!("Network I/O error: {err}"),
        }
    }
}
