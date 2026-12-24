//! Client-side loopback bridge forwarding local `127.0.0.1` traffic from
//! `NFS14.exe` into an `iroh` `QUIC` connection toward the host.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Connection;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::task::JoinHandle;

use super::mux::{
    BROADCAST_SLOT, GameplayDatagram, MAX_QOS_DGRAM_BYTES, StreamHeader, TunnelChannel,
    pump_tcp_and_quic, read_framed_datagram, write_framed_datagram, write_stream_header,
};
use crate::endpoint::IrohNode;
use crate::error::NetworkError;

/// Default timeout waiting for a host `QoS` UDP probe response.
const DEFAULT_QOS_RELAY_TIMEOUT: Duration = Duration::from_secs(3);

/// Local `127.0.0.1` ports bound by [`ClientLoopbackBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgePorts {
    /// EA Redirector `TCP` port (`42127`).
    pub redirector_tcp: u16,
    /// `Blaze` / `ByteVault` `TCP` port (`14219`).
    pub blaze_tcp: u16,
    /// `DirtySDK` `QoS` HTTP `TCP` port (`17502`).
    pub qos_http_tcp: u16,
    /// `DirtySDK` `QoS` primary UDP probe port (`17502`).
    pub qos_udp_primary: u16,
    /// `DirtySDK` `QoS` secondary UDP probe port (`17503`).
    pub qos_udp_secondary: u16,
    /// `DirtySDK` real-time gameplay UDP port (`3659`).
    pub gameplay_udp: u16,
}

impl Default for BridgePorts {
    fn default() -> Self {
        Self {
            redirector_tcp: 42_127,
            blaze_tcp: 14_219,
            qos_http_tcp: 17_502,
            qos_udp_primary: 17_502,
            qos_udp_secondary: 17_503,
            gameplay_udp: 3_659,
        }
    }
}

impl BridgePorts {
    /// Uses OS-assigned ephemeral ports (`0`) for isolated loopback testing.
    #[must_use]
    pub const fn ephemeral() -> Self {
        Self {
            redirector_tcp: 0,
            blaze_tcp: 0,
            qos_http_tcp: 0,
            qos_udp_primary: 0,
            qos_udp_secondary: 0,
            gameplay_udp: 0,
        }
    }
}

/// Configuration for [`ClientLoopbackBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientBridgeConfig {
    /// Local loopback ports to bind.
    pub ports: BridgePorts,
    /// Maximum concurrent relayed `QUIC` streams (backpressure guard).
    pub max_concurrent_streams: usize,
    /// Logical peer slot stamped onto outbound gameplay datagrams.
    pub local_slot: u16,
    /// Default destination slot for outbound gameplay datagrams (`BROADCAST_SLOT` for mesh).
    pub default_dst_slot: u16,
    /// Optional pre-registered local game UDP target receiving inbound datagrams before
    /// the local game sends its first outbound packet.
    pub initial_game_target: Option<SocketAddr>,
}

impl Default for ClientBridgeConfig {
    fn default() -> Self {
        Self {
            ports: BridgePorts::default(),
            max_concurrent_streams: 128,
            local_slot: 1,
            default_dst_slot: BROADCAST_SLOT,
            initial_game_target: None,
        }
    }
}

/// Actual socket addresses bound by a running [`ClientLoopbackBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundBridgeAddrs {
    /// Bound `Redirector` `TCP` listener address.
    pub redirector_tcp: SocketAddr,
    /// Bound `Blaze` / `ByteVault` `TCP` listener address.
    pub blaze_tcp: SocketAddr,
    /// Bound `QoS` HTTP `TCP` listener address.
    pub qos_http_tcp: SocketAddr,
    /// Bound `QoS` primary UDP socket address.
    pub qos_udp_primary: SocketAddr,
    /// Bound `QoS` secondary UDP socket address.
    pub qos_udp_secondary: SocketAddr,
    /// Bound gameplay `UDP` (`3659`) relay socket address.
    pub gameplay_udp: SocketAddr,
}

/// Running client-side loopback bridge forwarding `127.0.0.1` <-> `iroh`.
#[derive(Debug)]
pub struct ClientLoopbackBridge {
    addrs: BoundBridgeAddrs,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

async fn bind_tcp(port: u16, label: &str) -> Result<TcpListener, NetworkError> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    TcpListener::bind(addr)
        .await
        .map_err(|err| NetworkError::BindFailed(format!("{label} ({addr}): {err}")))
}

async fn bind_udp(port: u16, label: &str) -> Result<UdpSocket, NetworkError> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    UdpSocket::bind(addr)
        .await
        .map_err(|err| NetworkError::BindFailed(format!("{label} ({addr}): {err}")))
}

impl ClientLoopbackBridge {
    /// Binds all six loopback sockets upfront (rolling back automatically if any bind
    /// fails) and starts relaying traffic over `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::BindFailed`] if any local port cannot be bound.
    pub async fn start(conn: Connection, config: ClientBridgeConfig) -> Result<Self, NetworkError> {
        let redir_tcp = bind_tcp(config.ports.redirector_tcp, "Redirector TCP").await?;
        let blaze_tcp = bind_tcp(config.ports.blaze_tcp, "Blaze TCP").await?;
        let qos_http_tcp = bind_tcp(config.ports.qos_http_tcp, "QoS HTTP TCP").await?;
        let qos_udp_1 = bind_udp(config.ports.qos_udp_primary, "QoS UDP primary").await?;
        let qos_udp_2 = bind_udp(config.ports.qos_udp_secondary, "QoS UDP secondary").await?;
        let game_udp = Arc::new(bind_udp(config.ports.gameplay_udp, "Gameplay UDP 3659").await?);

        let addrs = BoundBridgeAddrs {
            redirector_tcp: redir_tcp.local_addr()?,
            blaze_tcp: blaze_tcp.local_addr()?,
            qos_http_tcp: qos_http_tcp.local_addr()?,
            qos_udp_primary: qos_udp_1.local_addr()?,
            qos_udp_secondary: qos_udp_2.local_addr()?,
            gameplay_udp: game_udp.local_addr()?,
        };
        tracing::info!(
            redirector = %addrs.redirector_tcp,
            blaze = %addrs.blaze_tcp,
            qos_http = %addrs.qos_http_tcp,
            qos_udp_primary = %addrs.qos_udp_primary,
            qos_udp_secondary = %addrs.qos_udp_secondary,
            gameplay_udp = %addrs.gameplay_udp,
            local_slot = config.local_slot,
            "client loopback bridge bound"
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(config.max_concurrent_streams.max(1)));
        let game_target = Arc::new(RwLock::new(config.initial_game_target));

        let tasks = vec![
            spawn_tcp_bridge(
                redir_tcp,
                conn.clone(),
                TunnelChannel::RedirectorTcp,
                Arc::clone(&permits),
                shutdown_rx.clone(),
            ),
            spawn_tcp_bridge(
                blaze_tcp,
                conn.clone(),
                TunnelChannel::BlazeTcp,
                Arc::clone(&permits),
                shutdown_rx.clone(),
            ),
            spawn_tcp_bridge(
                qos_http_tcp,
                conn.clone(),
                TunnelChannel::QosHttpTcp,
                Arc::clone(&permits),
                shutdown_rx.clone(),
            ),
            spawn_qos_udp_bridge(
                Arc::new(qos_udp_1),
                conn.clone(),
                TunnelChannel::QosUdpPrimary,
                Arc::clone(&permits),
                shutdown_rx.clone(),
            ),
            spawn_qos_udp_bridge(
                Arc::new(qos_udp_2),
                conn.clone(),
                TunnelChannel::QosUdpSecondary,
                permits,
                shutdown_rx.clone(),
            ),
            spawn_gameplay_udp_tx(
                Arc::clone(&game_udp),
                conn.clone(),
                config.local_slot,
                config.default_dst_slot,
                Arc::clone(&game_target),
                shutdown_rx.clone(),
            ),
            spawn_gameplay_udp_rx(game_udp, conn, game_target, shutdown_rx),
        ];

        Ok(Self {
            addrs,
            shutdown_tx,
            tasks,
        })
    }

    /// Returns the actual bound `127.0.0.1` addresses for every bridged socket.
    #[must_use]
    pub const fn bound_addrs(&self) -> BoundBridgeAddrs {
        self.addrs
    }

    /// Stops all bridge tasks cleanly and drops every local socket.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

fn spawn_tcp_bridge(
    listener: TcpListener,
    conn: Connection,
    channel: TunnelChannel,
    permits: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut children: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, peer)) = accepted else {
                        break;
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        tracing::warn!(?channel, "bridge stream limit reached; dropping local connection");
                        drop(tcp);
                        continue;
                    };
                    let conn_c = conn.clone();
                    children.retain(|h| !h.is_finished());
                    children.push(tokio::spawn(async move {
                        let _permit = permit;
                        tracing::debug!(?channel, %peer, "bridge accepted local TCP connection");
                        let Ok((mut send, recv)) = conn_c.open_bi().await.map_err(|err| {
                            tracing::warn!(?channel, %peer, error = %err, "bridge failed to open iroh stream");
                            err
                        }) else {
                            return;
                        };
                        let header = StreamHeader {
                            channel,
                            src_port: peer.port(),
                        };
                        if let Err(err) = write_stream_header(&mut send, header).await {
                            tracing::warn!(?channel, %peer, error = %err, "bridge failed to write stream header");
                            return;
                        }
                        if let Err(err) = pump_tcp_and_quic(tcp, send, recv).await {
                            tracing::debug!(?channel, %peer, error = %err, "bridge TCP/QUIC relay closed with error");
                        }
                    }));
                }
            }
        }
        for child in children {
            child.abort();
        }
    })
}

fn spawn_qos_udp_bridge(
    socket: Arc<UdpSocket>,
    conn: Connection,
    channel: TunnelChannel,
    permits: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; MAX_QOS_DGRAM_BYTES];
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                recv = socket.recv_from(&mut buf) => {
                    let (len, peer) = match recv {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == ErrorKind::ConnectionReset => continue,
                        Err(_) => break,
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        continue;
                    };
                    let payload = buf[..len].to_vec();
                    let sock_c = Arc::clone(&socket);
                    let conn_c = conn.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let fut = async {
                            let (mut send, mut recv) = conn_c
                                .open_bi()
                                .await
                                .map_err(|err| NetworkError::Stream(err.to_string()))?;
                            write_stream_header(
                                &mut send,
                                StreamHeader {
                                    channel,
                                    src_port: peer.port(),
                                },
                            )
                            .await?;
                            write_framed_datagram(&mut send, &payload).await?;
                            let _ = send.finish();
                            if let Some(reply) = read_framed_datagram(&mut recv).await? {
                                let _ = sock_c.send_to(&reply, peer).await;
                            }
                            Ok::<(), NetworkError>(())
                        };
                        let _ = tokio::time::timeout(DEFAULT_QOS_RELAY_TIMEOUT, fut).await;
                    });
                }
            }
        }
    })
}

fn spawn_gameplay_udp_tx(
    socket: Arc<UdpSocket>,
    conn: Connection,
    local_slot: u16,
    dst_slot: u16,
    game_target: Arc<RwLock<Option<SocketAddr>>>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                recv = socket.recv_from(&mut buf) => {
                    let (len, peer) = match recv {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == ErrorKind::ConnectionReset => continue,
                        Err(_) => break,
                    };
                    {
                        let mut target = game_target.write().await;
                        *target = Some(peer);
                    }
                    let dgram = GameplayDatagram {
                        src_slot: local_slot,
                        dst_slot,
                        payload: buf[..len].to_vec(),
                    };
                    if let Err(err) = IrohNode::send_datagram(&conn, &dgram.encode()) {
                        tracing::debug!(error = %err, "failed to forward gameplay datagram to iroh");
                    }
                }
            }
        }
    })
}

fn spawn_gameplay_udp_rx(
    socket: Arc<UdpSocket>,
    conn: Connection,
    game_target: Arc<RwLock<Option<SocketAddr>>>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                raw = IrohNode::recv_datagram(&conn) => {
                    let Ok(bytes) = raw else {
                        break;
                    };
                    let Ok(dgram) = GameplayDatagram::decode(&bytes) else {
                        continue;
                    };
                    let target = *game_target.read().await;
                    if let Some(addr) = target {
                        let _ = socket.send_to(&dgram.payload, addr).await;
                    }
                }
            }
        }
    })
}
