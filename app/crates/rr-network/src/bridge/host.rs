//! Host-side `iroh` demultiplexer forwarding reliable streams to local `rr-server`
//! listeners and routing unreliable gameplay `UDP 3659` datagrams across the peer mesh.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::task::JoinHandle;

use super::mux::{
    BROADCAST_SLOT, GameplayDatagram, HOST_SLOT, MAX_QOS_DGRAM_BYTES, TunnelChannel,
    pump_tcp_and_quic, read_framed_datagram, read_framed_message, read_stream_header,
    write_framed_datagram, write_framed_message,
};
use crate::endpoint::IrohNode;
use crate::error::NetworkError;
use crate::route::{RouteKind, classify_connection_route};

/// Authenticated peer context passed to a [`ControlRpcHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerControlContext {
    /// Logical mesh peer slot assigned to this `iroh` connection.
    pub peer_slot: u16,
    /// Hex-encoded Ed25519 `iroh` `EndpointId` of the remote peer.
    pub remote_endpoint_id: String,
    /// Observed route kind (`DirectP2p`, `DerpRelay`, or `Unknown`).
    pub route_kind: RouteKind,
}

/// Response returned by a [`ControlRpcHandler`] for one `TunnelChannel::ControlRpc` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRpcOutcome {
    /// Serialized reply payload written back on the control stream.
    pub response: Vec<u8>,
    /// Optional `(close_code, reason)` instructing the demux to close the peer's
    /// `iroh` connection right after delivering `response`.
    pub close_connection: Option<(u32, Vec<u8>)>,
}

impl ControlRpcOutcome {
    /// Replies with `response` and keeps the `iroh` connection open.
    #[must_use]
    pub const fn reply(response: Vec<u8>) -> Self {
        Self {
            response,
            close_connection: None,
        }
    }

    /// Replies with `response` and then closes the `iroh` connection with `close_code`.
    #[must_use]
    pub fn reply_and_close(response: Vec<u8>, close_code: u32, reason: impl Into<Vec<u8>>) -> Self {
        Self {
            response,
            close_connection: Some((close_code, reason.into())),
        }
    }
}

/// Boxed future returned by [`ControlRpcHandler`].
pub type ControlRpcFuture = Pin<Box<dyn Future<Output = ControlRpcOutcome> + Send>>;

/// Async callback handling incoming `TunnelChannel::ControlRpc` requests on the host.
pub type ControlRpcHandler =
    Arc<dyn Fn(PeerControlContext, Vec<u8>) -> ControlRpcFuture + Send + Sync>;

/// Upstream local `rr-server` socket addresses targeted by [`HostConnectionDemux`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostUpstreamTargets {
    /// Local `Redirector` `TCP` listener.
    pub redirector_tcp: SocketAddr,
    /// Local `Blaze` / `ByteVault` `TCP` listener.
    pub blaze_tcp: SocketAddr,
    /// Local `QoS` HTTP `TCP` listener.
    pub qos_http_tcp: SocketAddr,
    /// Local `QoS` primary UDP socket.
    pub qos_udp_primary: SocketAddr,
    /// Local `QoS` secondary UDP socket.
    pub qos_udp_secondary: SocketAddr,
    /// Optional local host gameplay `UDP` (`3659`) socket receiving peer traffic.
    pub gameplay_udp: Option<SocketAddr>,
}

/// Configuration for [`HostConnectionDemux`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostDemuxConfig {
    /// Upstream local `rr-server` targets.
    pub targets: HostUpstreamTargets,
    /// Maximum concurrent streams accepted per peer (backpressure guard).
    pub max_concurrent_streams: usize,
    /// Timeout when connecting to local upstream `TCP` listeners.
    pub connect_timeout: Duration,
    /// Timeout waiting for local `QoS` UDP probe replies.
    pub qos_udp_timeout: Duration,
}

impl HostDemuxConfig {
    /// Builds a config with sensible defaults for the provided upstream targets.
    #[must_use]
    pub const fn new(targets: HostUpstreamTargets) -> Self {
        Self {
            targets,
            max_concurrent_streams: 256,
            connect_timeout: Duration::from_secs(5),
            qos_udp_timeout: Duration::from_secs(2),
        }
    }
}

/// Thread-safe registry routing `UDP 3659` gameplay datagrams between connected
/// `iroh` peers and the host's local game socket.
#[derive(Debug, Default)]
pub struct PeerMeshRouter {
    peers: RwLock<BTreeMap<u16, Connection>>,
}

impl PeerMeshRouter {
    /// Creates an empty [`PeerMeshRouter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces the active `iroh` connection for `slot`.
    pub async fn register_peer(&self, slot: u16, conn: Connection) {
        self.peers.write().await.insert(slot, conn);
    }

    /// Removes `slot` from the mesh registry.
    pub async fn unregister_peer(&self, slot: u16) {
        self.peers.write().await.remove(&slot);
    }

    /// Removes `slot` from the mesh registry and immediately closes its `iroh` QUIC
    /// connection with the provided application close code and reason.
    /// Returns `true` if a peer was registered at `slot`.
    pub async fn disconnect_peer(&self, slot: u16, close_code: u32, reason: &[u8]) -> bool {
        let removed = self.peers.write().await.remove(&slot);
        if let Some(conn) = removed {
            conn.close(close_code.into(), reason);
            true
        } else {
            false
        }
    }

    /// Returns the number of currently registered peer connections.
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// Routes an incoming gameplay datagram from `from_slot` according to `dst_slot`.
    pub async fn route_gameplay_datagram(
        &self,
        from_slot: u16,
        dgram: &GameplayDatagram,
        host_udp: Option<&UdpSocket>,
        host_target: Option<SocketAddr>,
    ) {
        let send_to_host = async {
            if let (Some(sock), Some(addr)) = (host_udp, host_target) {
                let _ = sock.send_to(&dgram.payload, addr).await;
            }
        };

        if dgram.dst_slot == HOST_SLOT {
            send_to_host.await;
            return;
        }

        let encoded = GameplayDatagram {
            src_slot: from_slot,
            dst_slot: dgram.dst_slot,
            payload: dgram.payload.clone(),
        }
        .encode();

        if dgram.dst_slot == BROADCAST_SLOT {
            send_to_host.await;
            let targets: Vec<Connection> = self
                .peers
                .read()
                .await
                .iter()
                .filter(|&(&slot, _)| slot != from_slot)
                .map(|(_, conn)| conn.clone())
                .collect();
            for peer_conn in targets {
                let _ = IrohNode::send_datagram(&peer_conn, &encoded);
            }
            return;
        }

        if dgram.dst_slot != from_slot {
            let maybe_conn = self.peers.read().await.get(&dgram.dst_slot).cloned();
            if let Some(peer_conn) = maybe_conn {
                let _ = IrohNode::send_datagram(&peer_conn, &encoded);
            }
        }
    }

    /// Sends a gameplay payload originating from the host (`HOST_SLOT`) to `dst_slot`
    /// (or broadcasts to every peer when `dst_slot == BROADCAST_SLOT`).
    pub async fn send_from_host(&self, payload: &[u8], dst_slot: u16) {
        let encoded = GameplayDatagram {
            src_slot: HOST_SLOT,
            dst_slot,
            payload: payload.to_vec(),
        }
        .encode();

        let peers = self.peers.read().await;
        if dst_slot == BROADCAST_SLOT {
            for peer_conn in peers.values() {
                let _ = IrohNode::send_datagram(peer_conn, &encoded);
            }
        } else if let Some(peer_conn) = peers.get(&dst_slot) {
            let _ = IrohNode::send_datagram(peer_conn, &encoded);
        }
    }
}

/// Thread-safe registry mapping local ephemeral TCP source ports dialed by
/// [`HostConnectionDemux`] toward the `Blaze` listener to their originating
/// `iroh` mesh `peer_slot`.
#[derive(Debug, Default)]
pub struct BlazePeerRegistry {
    ports: RwLock<BTreeMap<u16, u16>>,
}

impl BlazePeerRegistry {
    /// Creates an empty [`BlazePeerRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Associates a local ephemeral TCP source port with `peer_slot`.
    pub async fn register(&self, local_port: u16, peer_slot: u16) {
        self.ports.write().await.insert(local_port, peer_slot);
    }

    /// Removes a local ephemeral TCP source port mapping after stream completion.
    pub async fn unregister(&self, local_port: u16) {
        self.ports.write().await.remove(&local_port);
    }

    /// Looks up the `iroh` mesh `peer_slot` owning the given TCP source port.
    pub async fn lookup(&self, local_port: u16) -> Option<u16> {
        self.ports.read().await.get(&local_port).copied()
    }
}

/// Active host-side demultiplexer attached to one connected peer `iroh` connection.
#[derive(Debug)]
pub struct HostConnectionDemux {
    peer_slot: u16,
    mesh: Arc<PeerMeshRouter>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl HostConnectionDemux {
    /// Registers `conn` under `peer_slot` in `mesh` and spawns stream and datagram
    /// demultiplexing tasks.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::BindFailed`] if binding the optional local gameplay
    /// forwarding socket fails.
    pub async fn spawn_for_peer(
        peer_slot: u16,
        conn: Connection,
        config: HostDemuxConfig,
        mesh: Arc<PeerMeshRouter>,
    ) -> Result<Self, NetworkError> {
        Self::spawn_for_peer_with_control(peer_slot, conn, config, mesh, None).await
    }

    /// Registers `conn` under `peer_slot` in `mesh` and spawns stream, optional
    /// control-RPC, and datagram demultiplexing tasks.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::BindFailed`] if binding the optional local gameplay
    /// forwarding socket fails.
    pub async fn spawn_for_peer_with_control(
        peer_slot: u16,
        conn: Connection,
        config: HostDemuxConfig,
        mesh: Arc<PeerMeshRouter>,
        control_handler: Option<ControlRpcHandler>,
    ) -> Result<Self, NetworkError> {
        Self::spawn_for_peer_with_registry(peer_slot, conn, config, mesh, control_handler, None)
            .await
    }

    /// Registers `conn` under `peer_slot` in `mesh` and spawns stream, optional
    /// control-RPC, `Blaze` source-port attribution, and datagram demultiplexing tasks.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::BindFailed`] if binding the optional local gameplay
    /// forwarding socket fails.
    pub async fn spawn_for_peer_with_registry(
        peer_slot: u16,
        conn: Connection,
        config: HostDemuxConfig,
        mesh: Arc<PeerMeshRouter>,
        control_handler: Option<ControlRpcHandler>,
        blaze_registry: Option<Arc<BlazePeerRegistry>>,
    ) -> Result<Self, NetworkError> {
        let host_udp = if config.targets.gameplay_udp.is_some() {
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
            let sock = UdpSocket::bind(addr)
                .await
                .map_err(|err| NetworkError::BindFailed(format!("host gameplay UDP: {err}")))?;
            Some(Arc::new(sock))
        } else {
            None
        };

        mesh.register_peer(peer_slot, conn.clone()).await;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(config.max_concurrent_streams.max(1)));

        let stream_task = spawn_stream_demux(
            peer_slot,
            conn.clone(),
            config,
            permits,
            Arc::clone(&mesh),
            control_handler,
            blaze_registry,
            shutdown_rx.clone(),
        );
        let dgram_task = spawn_datagram_demux(
            peer_slot,
            conn,
            config.targets.gameplay_udp,
            host_udp,
            Arc::clone(&mesh),
            shutdown_rx,
        );

        Ok(Self {
            peer_slot,
            mesh,
            shutdown_tx,
            tasks: vec![stream_task, dgram_task],
        })
    }

    /// Stops demultiplexing tasks cleanly and removes the peer from [`PeerMeshRouter`].
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.mesh.unregister_peer(self.peer_slot).await;
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_stream_demux(
    peer_slot: u16,
    conn: Connection,
    config: HostDemuxConfig,
    permits: Arc<Semaphore>,
    mesh: Arc<PeerMeshRouter>,
    control_handler: Option<ControlRpcHandler>,
    blaze_registry: Option<Arc<BlazePeerRegistry>>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut children: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                bi = conn.accept_bi() => {
                    let Ok((send, recv)) = bi else {
                        break;
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        tracing::warn!("host demux stream limit reached; dropping stream");
                        continue;
                    };
                    let conn_c = conn.clone();
                    let mesh_c = Arc::clone(&mesh);
                    let handler_c = control_handler.clone();
                    let reg_c = blaze_registry.clone();
                    children.retain(|h| !h.is_finished());
                    children.push(tokio::spawn(async move {
                        let _permit = permit;
                        handle_stream(peer_slot, conn_c, send, recv, config, mesh_c, handler_c, reg_c).await;
                    }));
                }
            }
        }
        for child in children {
            child.abort();
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    peer_slot: u16,
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    config: HostDemuxConfig,
    mesh: Arc<PeerMeshRouter>,
    control_handler: Option<ControlRpcHandler>,
    blaze_registry: Option<Arc<BlazePeerRegistry>>,
) {
    let Ok(header) = read_stream_header(&mut recv).await else {
        return;
    };
    let targets = config.targets;
    match header.channel {
        TunnelChannel::RedirectorTcp => {
            forward_tcp(targets.redirector_tcp, config.connect_timeout, send, recv).await;
        }
        TunnelChannel::BlazeTcp => {
            forward_blaze_tcp(
                targets.blaze_tcp,
                config.connect_timeout,
                peer_slot,
                blaze_registry,
                send,
                recv,
            )
            .await;
        }
        TunnelChannel::QosHttpTcp => {
            forward_tcp(targets.qos_http_tcp, config.connect_timeout, send, recv).await;
        }
        TunnelChannel::QosUdpPrimary => {
            forward_qos_udp(targets.qos_udp_primary, config.qos_udp_timeout, send, recv).await;
        }
        TunnelChannel::QosUdpSecondary => {
            forward_qos_udp(
                targets.qos_udp_secondary,
                config.qos_udp_timeout,
                send,
                recv,
            )
            .await;
        }
        TunnelChannel::ControlPing => {
            if let Ok(Some(payload)) = read_framed_datagram(&mut recv).await {
                let _ = write_framed_datagram(&mut send, &payload).await;
            }
            let _ = send.finish();
        }
        TunnelChannel::ControlRpc => {
            handle_control_rpc_stream(peer_slot, conn, send, recv, mesh, control_handler).await;
        }
    }
}

async fn handle_control_rpc_stream(
    peer_slot: u16,
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    mesh: Arc<PeerMeshRouter>,
    control_handler: Option<ControlRpcHandler>,
) {
    let Some(handler) = control_handler else {
        let _ = send.finish();
        return;
    };
    let Ok(Some(payload)) = read_framed_message(&mut recv).await else {
        let _ = send.finish();
        return;
    };
    let ctx = PeerControlContext {
        peer_slot,
        remote_endpoint_id: conn.remote_id().to_string(),
        route_kind: classify_connection_route(&conn).kind,
    };
    let outcome = handler(ctx, payload).await;
    let _ = write_framed_message(&mut send, &outcome.response).await;
    let _ = send.finish();
    if let Some((code, reason)) = outcome.close_connection {
        let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
        mesh.unregister_peer(peer_slot).await;
        conn.close(code.into(), &reason);
    }
}

async fn forward_tcp(target: SocketAddr, timeout: Duration, send: SendStream, recv: RecvStream) {
    let Ok(Ok(tcp)) = tokio::time::timeout(timeout, TcpStream::connect(target)).await else {
        return;
    };
    let _ = pump_tcp_and_quic(tcp, send, recv).await;
}

async fn forward_blaze_tcp(
    target: SocketAddr,
    timeout: Duration,
    peer_slot: u16,
    blaze_registry: Option<Arc<BlazePeerRegistry>>,
    send: SendStream,
    recv: RecvStream,
) {
    let Some(registry) = blaze_registry else {
        forward_tcp(target, timeout, send, recv).await;
        return;
    };
    if !target.is_ipv4() {
        forward_tcp(target, timeout, send, recv).await;
        return;
    }
    let Ok(socket) = TcpSocket::new_v4() else {
        return;
    };
    let bind_ip = if target.ip().is_loopback() {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    if socket
        .bind(SocketAddr::V4(SocketAddrV4::new(bind_ip, 0)))
        .is_err()
    {
        return;
    }
    let Ok(local_addr) = socket.local_addr() else {
        return;
    };
    let local_port = local_addr.port();
    // Register BEFORE connect so the Blaze accept loop observes the peer slot with zero race.
    registry.register(local_port, peer_slot).await;
    if let Ok(Ok(tcp)) = tokio::time::timeout(timeout, socket.connect(target)).await {
        let _ = pump_tcp_and_quic(tcp, send, recv).await;
    }
    registry.unregister(local_port).await;
}

async fn forward_qos_udp(
    target: SocketAddr,
    timeout: Duration,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let Ok(Some(probe)) = read_framed_datagram(&mut recv).await else {
        return;
    };
    let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return;
    };
    if sock.send_to(&probe, target).await.is_err() {
        return;
    }
    let mut buf = [0u8; MAX_QOS_DGRAM_BYTES];
    if let Ok(Ok((len, _))) = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
        let _ = write_framed_datagram(&mut send, &buf[..len]).await;
    }
    let _ = send.finish();
}

fn spawn_datagram_demux(
    peer_slot: u16,
    conn: Connection,
    host_target: Option<SocketAddr>,
    host_udp: Option<Arc<UdpSocket>>,
    mesh: Arc<PeerMeshRouter>,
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
                    mesh.route_gameplay_datagram(
                        peer_slot,
                        &dgram,
                        host_udp.as_deref(),
                        host_target,
                    )
                    .await;
                }
            }
        }
    })
}
