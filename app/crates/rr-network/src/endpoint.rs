//! Managed `iroh` QUIC endpoint lifecycle: ALPN `rivals-revive/1`, automatic NAT
//! hole-punching, strict `--relay-only` mode (no direct IP sockets or addresses
//! announced), bounded retries/timeouts, and reliable/datagram helpers.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use iroh::address_lookup::AddrFilter;
use iroh::endpoint::{Connection, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr};
use rr_api_types::{IROH_ALPN, IROH_ALPN_STR, IrohEndpointInfo};

use crate::error::NetworkError;
use crate::identity::endpoint_addr_from_info;

/// Default timeout for establishing a QUIC connection to a peer.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default timeout for waiting until the endpoint reaches a `DERP` relay.
pub const DEFAULT_ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default initial backoff delay between reconnect attempts.
pub const DEFAULT_RECONNECT_BASE_DELAY: Duration = Duration::from_millis(250);
/// Default maximum number of connection attempts in [`IrohNode::connect_with_retry`].
pub const DEFAULT_RECONNECT_MAX_ATTEMPTS: usize = 3;
/// Default QUIC keep-alive interval preventing idle relay path expiry (`30s` in `iroh`).
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Relay selection strategy for [`IrohNodeConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum IrohRelaySetting {
    /// Use `iroh`'s default production `DERP` relay map.
    #[default]
    Default,
    /// Disable `DERP` relays (only valid for direct LAN/loopback testing).
    Disabled,
    /// Route through a custom `DERP` relay URL.
    Custom(RelayUrl),
}

/// Configuration for binding an [`IrohNode`].
#[derive(Clone)]
pub struct IrohNodeConfig {
    /// Optional persistent Ed25519 identity key (redacted in `Debug`).
    pub secret_key: Option<SecretKey>,
    /// When `true`, clears IP transports and filters published addresses to relay-only,
    /// preventing any direct IP address from being exposed (used on official public server nodes).
    pub relay_only: bool,
    /// Relay configuration.
    pub relay_setting: IrohRelaySetting,
    /// When `true`, binds strictly to `127.0.0.1:0` with no external DNS/relay lookup.
    pub local_loopback_only: bool,
    /// ALPN protocol tag negotiated during the `TLS` 1.3 handshake.
    pub alpn: Vec<u8>,
    /// Per-attempt connection timeout.
    pub connect_timeout: Duration,
    /// Timeout when waiting for relay registration via [`IrohNode::wait_online`].
    pub online_timeout: Duration,
    /// Maximum attempts used by [`IrohNode::connect_with_retry`].
    pub max_reconnect_attempts: usize,
    /// Base delay for exponential backoff in [`IrohNode::connect_with_retry`].
    pub reconnect_base_delay: Duration,
}

impl fmt::Debug for IrohNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohNodeConfig")
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("relay_only", &self.relay_only)
            .field("relay_setting", &self.relay_setting)
            .field("local_loopback_only", &self.local_loopback_only)
            .field("alpn", &String::from_utf8_lossy(&self.alpn))
            .field("connect_timeout", &self.connect_timeout)
            .field("online_timeout", &self.online_timeout)
            .field("max_reconnect_attempts", &self.max_reconnect_attempts)
            .field("reconnect_base_delay", &self.reconnect_base_delay)
            .finish()
    }
}

impl Default for IrohNodeConfig {
    fn default() -> Self {
        Self {
            secret_key: None,
            relay_only: false,
            relay_setting: IrohRelaySetting::Default,
            local_loopback_only: false,
            alpn: IROH_ALPN.to_vec(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            online_timeout: DEFAULT_ONLINE_TIMEOUT,
            max_reconnect_attempts: DEFAULT_RECONNECT_MAX_ATTEMPTS,
            reconnect_base_delay: DEFAULT_RECONNECT_BASE_DELAY,
        }
    }
}

impl IrohNodeConfig {
    /// Builds a config that strictly hides direct IP addresses behind `DERP` relays.
    #[must_use]
    pub fn relay_only() -> Self {
        Self {
            relay_only: true,
            ..Self::default()
        }
    }

    /// Builds an offline loopback-only config (`127.0.0.1:0`, relays disabled) for tests.
    #[must_use]
    pub fn local_loopback() -> Self {
        Self {
            local_loopback_only: true,
            relay_setting: IrohRelaySetting::Disabled,
            ..Self::default()
        }
    }
}

/// Active managed `iroh` QUIC endpoint.
pub struct IrohNode {
    endpoint: Endpoint,
    alpn: Vec<u8>,
    relay_only: bool,
    connect_timeout: Duration,
    online_timeout: Duration,
    max_reconnect_attempts: usize,
    reconnect_base_delay: Duration,
}

impl fmt::Debug for IrohNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohNode")
            .field("endpoint_id", &self.endpoint.id())
            .field("relay_only", &self.relay_only)
            .field("alpn", &String::from_utf8_lossy(&self.alpn))
            .finish_non_exhaustive()
    }
}

impl IrohNode {
    /// Configures and binds an `iroh` QUIC endpoint according to `config`.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::BindFailed`] on invalid configuration (such as
    /// `relay_only` combined with `IrohRelaySetting::Disabled`) or bind failure.
    pub async fn bind(config: IrohNodeConfig) -> Result<Self, NetworkError> {
        if config.relay_only && matches!(config.relay_setting, IrohRelaySetting::Disabled) {
            return Err(NetworkError::BindFailed(
                "relay_only mode requires an enabled DERP relay".to_owned(),
            ));
        }
        if config.relay_only && config.local_loopback_only {
            return Err(NetworkError::BindFailed(
                "relay_only cannot be combined with local_loopback_only".to_owned(),
            ));
        }

        let relay_mode = match &config.relay_setting {
            IrohRelaySetting::Default => RelayMode::Default,
            IrohRelaySetting::Disabled => RelayMode::Disabled,
            IrohRelaySetting::Custom(url) => RelayMode::custom([url.clone()]),
        };

        let transport = QuicTransportConfig::builder()
            .keep_alive_interval(DEFAULT_KEEP_ALIVE_INTERVAL)
            .build();
        let mut builder = if config.local_loopback_only {
            Endpoint::builder(presets::Minimal)
        } else {
            Endpoint::builder(presets::N0)
        }
        .alpns(vec![config.alpn.clone()])
        .relay_mode(relay_mode)
        .transport_config(transport);

        if let Some(secret_key) = config.secret_key {
            builder = builder.secret_key(secret_key);
        }

        if config.relay_only {
            // Suppress all direct IP sockets and restrict published records to relay URLs only.
            builder = builder
                .clear_ip_transports()
                .addr_filter(AddrFilter::relay_only());
        } else if config.local_loopback_only {
            let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
            builder = builder
                .clear_ip_transports()
                .bind_addr(loopback)
                .map_err(|err| NetworkError::BindFailed(err.to_string()))?;
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|err| NetworkError::BindFailed(err.to_string()))?;

        tracing::info!(
            endpoint_id = %endpoint.id(),
            relay_only = config.relay_only,
            local_loopback_only = config.local_loopback_only,
            "iroh endpoint bound"
        );

        Ok(Self {
            endpoint,
            alpn: config.alpn,
            relay_only: config.relay_only,
            connect_timeout: config.connect_timeout,
            online_timeout: config.online_timeout,
            max_reconnect_attempts: config.max_reconnect_attempts.max(1),
            reconnect_base_delay: config.reconnect_base_delay,
        })
    }

    /// Waits until the endpoint registers with at least one `DERP` relay, bounded by
    /// `online_timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::ConnectTimeout`] if the endpoint does not come online in time.
    pub async fn wait_online(&self) -> Result<(), NetworkError> {
        tokio::time::timeout(self.online_timeout, self.endpoint.online())
            .await
            .map_err(|_| NetworkError::ConnectTimeout {
                peer: "DERP relay".to_owned(),
                timeout: self.online_timeout,
            })
    }

    /// Returns the cryptographic `EndpointId` (Ed25519 public key) of this node.
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns the current [`EndpointAddr`]. In `relay_only` mode, any direct IP
    /// transport address is defensively stripped.
    #[must_use]
    pub fn endpoint_addr(&self) -> EndpointAddr {
        let raw = self.endpoint.addr();
        if !self.relay_only {
            return raw;
        }
        let mut filtered = EndpointAddr::new(raw.id);
        for addr in raw.addrs {
            if !matches!(addr, TransportAddr::Ip(_)) {
                filtered = filtered.with_addrs([addr]);
            }
        }
        filtered
    }

    /// Returns direct IP socket addresses currently advertised by this node.
    /// Always empty in `relay_only` mode.
    #[must_use]
    pub fn direct_ip_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint_addr().ip_addrs().copied().collect()
    }

    /// Builds the shareable [`IrohEndpointInfo`] payload for the Cloudflare Worker directory.
    #[must_use]
    pub fn endpoint_info(&self) -> IrohEndpointInfo {
        let addr = self.endpoint_addr();
        let relay_url = addr.relay_urls().next().map(ToString::to_string);
        IrohEndpointInfo {
            endpoint_id: self.endpoint.id().to_string(),
            relay_url,
            relay_only: self.relay_only,
            alpn: IROH_ALPN_STR.to_owned(),
        }
    }

    /// Returns `true` when direct IP exposure is suppressed (`--relay-only`).
    #[must_use]
    pub const fn is_relay_only(&self) -> bool {
        self.relay_only
    }

    /// Borrows the underlying `iroh` [`Endpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Waits for the next incoming `iroh` connection handle without completing the
    /// TLS handshake on the caller task, so accept loops can handshake peers
    /// concurrently and never block or exit on one peer's transient error.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::AcceptClosed`] when the endpoint shuts down.
    pub async fn accept_incoming(&self) -> Result<iroh::endpoint::Incoming, NetworkError> {
        self.endpoint
            .accept()
            .await
            .ok_or(NetworkError::AcceptClosed)
    }

    /// Accepts the next incoming mutually authenticated `iroh` QUIC connection,
    /// ignoring transient per-peer handshake failures.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::AcceptClosed`] when the endpoint shuts down.
    pub async fn accept(&self) -> Result<Connection, NetworkError> {
        loop {
            let incoming = self.accept_incoming().await?;
            let accepting = match incoming.accept() {
                Ok(acc) => acc,
                Err(err) => {
                    tracing::debug!(error = %err, "rejected malformed incoming iroh handshake");
                    continue;
                }
            };
            match accepting.await {
                Ok(conn) => return Ok(conn),
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "incoming iroh handshake failed; continuing accept loop"
                    );
                }
            }
        }
    }

    /// Connects to a peer using its full [`EndpointAddr`], bounded by `connect_timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::ConnectTimeout`] or [`NetworkError::ConnectFailed`].
    pub async fn connect_addr(&self, addr: EndpointAddr) -> Result<Connection, NetworkError> {
        let peer = addr.id.to_string();
        let fut = self.endpoint.connect(addr, &self.alpn);
        match tokio::time::timeout(self.connect_timeout, fut).await {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(err)) => Err(NetworkError::ConnectFailed {
                peer,
                detail: err.to_string(),
            }),
            Err(_) => Err(NetworkError::ConnectTimeout {
                peer,
                timeout: self.connect_timeout,
            }),
        }
    }

    /// Connects to a peer by [`EndpointId`], resolving addresses via configured lookup services.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::ConnectTimeout`] or [`NetworkError::ConnectFailed`].
    pub async fn connect_by_id(&self, id: EndpointId) -> Result<Connection, NetworkError> {
        self.connect_addr(EndpointAddr::new(id)).await
    }

    /// Connects to a host described by a directory [`IrohEndpointInfo`].
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] if `info` is invalid or dialing fails.
    pub async fn connect_from_info(
        &self,
        info: &IrohEndpointInfo,
    ) -> Result<Connection, NetworkError> {
        let addr = endpoint_addr_from_info(info)?;
        self.connect_addr(addr).await
    }

    /// Attempts to connect to `addr` with bounded exponential backoff retries.
    ///
    /// # Errors
    ///
    /// Returns the error from the final failed attempt.
    pub async fn connect_with_retry(&self, addr: EndpointAddr) -> Result<Connection, NetworkError> {
        let mut last_err = None;
        for attempt in 0..self.max_reconnect_attempts {
            match self.connect_addr(addr.clone()).await {
                Ok(conn) => return Ok(conn),
                Err(err) => {
                    last_err = Some(err);
                    if attempt + 1 < self.max_reconnect_attempts {
                        let factor = 1u32
                            .checked_shl(u32::try_from(attempt).unwrap_or(5))
                            .unwrap_or(32);
                        let delay = self.reconnect_base_delay.saturating_mul(factor);
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| NetworkError::ConnectFailed {
            peer: addr.id.to_string(),
            detail: "no connection attempts executed".to_owned(),
        }))
    }

    /// Sends an unreliable, unordered QUIC datagram over `conn` (used for UDP `3659` traffic).
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::DatagramNotSupported`], [`NetworkError::DatagramTooLarge`],
    /// or [`NetworkError::Datagram`] on failure.
    pub fn send_datagram(conn: &Connection, payload: &[u8]) -> Result<(), NetworkError> {
        let max = conn
            .max_datagram_size()
            .ok_or(NetworkError::DatagramNotSupported)?;
        if payload.len() > max {
            return Err(NetworkError::DatagramTooLarge {
                len: payload.len(),
                max,
            });
        }
        conn.send_datagram(payload.to_vec().into())
            .map_err(|err| NetworkError::Datagram(err.to_string()))
    }

    /// Receives the next unreliable QUIC datagram from `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::Datagram`] if the connection closes or fails.
    pub async fn recv_datagram(conn: &Connection) -> Result<Vec<u8>, NetworkError> {
        conn.read_datagram()
            .await
            .map(|bytes| bytes.to_vec())
            .map_err(|err| NetworkError::Datagram(err.to_string()))
    }

    /// Gracefully closes the `iroh` endpoint and all associated sockets.
    pub async fn close(self) {
        self.endpoint.close().await;
    }
}
