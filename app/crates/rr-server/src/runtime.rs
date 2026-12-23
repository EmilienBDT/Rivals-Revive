//! Cross-platform `GameServerHandle` orchestrating local protocol listeners
//! (`Redirector`, `Blaze/ByteVault`, `QoS`), the incoming `iroh` P2P/DERP node,
//! optional Cloudflare Worker `1-minute` heartbeat sync, and clean shutdown.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rr_api_types::{
    DEFAULT_MAX_PLAYERS, IrohEndpointInfo, validate_max_players, validate_server_name,
};
use rr_core::AppPaths;
use rr_network::{
    HostConnectionDemux, HostDemuxConfig, IrohNode, IrohNodeConfig, PeerMeshRouter,
    load_or_generate_secret_key,
};
use rr_protocol::blaze::{BlazeCoreConfig, BlazeCoreRouter, BlazeSessionState, RedirectorConfig};
use rr_protocol::bytevault::{
    ByteVaultServerState, is_http_prefix, serve_bytevault_tls_connection,
};
use rr_protocol::dlc::DlcInventory;
use rr_protocol::fire2::Fire2Frame;
use rr_protocol::qos::{QosConfig, reply_qos_udp_once, serve_qos_http_stream};
use rr_protocol::tls::{ServerIdentity, TlsServerConfig, accept_tls11_rc4};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::error::{PortProtocol, ServerError};
use crate::lifecycle::{LifecycleSnapshot, ShutdownToken, StartupPhase};
use crate::ports::{BoundServerAddrs, ServerPorts, check_ports_available};
use crate::worker_sync::{
    WorkerHeartbeatConfig, WorkerSyncClient, WorkerSyncMode, spawn_heartbeat_loop,
};

/// Configuration passed to [`GameServerHandle::start`].
#[derive(Debug, Clone)]
pub struct GameServerConfig {
    /// Display name of the hosted server.
    pub server_name: String,
    /// Maximum allowed player capacity (`1..=12`, default `6`).
    pub max_players: u8,
    /// IPv4 address for local listeners (defaults to `127.0.0.1`).
    pub bind_ip: Ipv4Addr,
    /// Local listener ports.
    pub ports: ServerPorts,
    /// Optional override for the persistent data directory (PKI + `iroh` key).
    pub data_root: Option<PathBuf>,
    /// `iroh` QUIC/DERP configuration.
    pub iroh_config: IrohNodeConfig,
    /// Optional Cloudflare Worker directory synchronization config.
    pub worker_sync: Option<WorkerHeartbeatConfig>,
    /// When `true`, awaits relay connectivity via `IrohNode::wait_online`.
    pub wait_for_iroh_online: bool,
    /// When `true`, probes ports upfront and identifies blocking processes on conflict.
    pub check_ports_before_bind: bool,
    /// Optional local host gameplay `UDP 3659` target for `PeerMeshRouter`.
    pub host_gameplay_udp: Option<SocketAddr>,
}

impl Default for GameServerConfig {
    fn default() -> Self {
        Self {
            server_name: "Rivals Revive Server".to_owned(),
            max_players: DEFAULT_MAX_PLAYERS,
            bind_ip: Ipv4Addr::LOCALHOST,
            ports: ServerPorts::default(),
            data_root: None,
            iroh_config: IrohNodeConfig::default(),
            worker_sync: None,
            wait_for_iroh_online: false,
            check_ports_before_bind: true,
            host_gameplay_udp: None,
        }
    }
}

impl GameServerConfig {
    /// Builds an isolated loopback configuration with ephemeral ports for tests.
    #[must_use]
    pub fn local_test(data_root: PathBuf) -> Self {
        Self {
            server_name: "Test Server".to_owned(),
            max_players: DEFAULT_MAX_PLAYERS,
            bind_ip: Ipv4Addr::LOCALHOST,
            ports: ServerPorts::ephemeral(),
            data_root: Some(data_root),
            iroh_config: IrohNodeConfig::local_loopback(),
            worker_sync: None,
            wait_for_iroh_online: false,
            check_ports_before_bind: false,
            host_gameplay_udp: None,
        }
    }
}

/// Active running server instance supporting cooperative zero-leak shutdown.
#[derive(Debug)]
pub struct GameServerHandle {
    bound_addrs: BoundServerAddrs,
    iroh_node: Arc<IrohNode>,
    mesh: Arc<PeerMeshRouter>,
    shutdown_token: ShutdownToken,
    progress_tx: watch::Sender<LifecycleSnapshot>,
    listener_tasks: Vec<JoinHandle<()>>,
    demux_handles: Arc<Mutex<Vec<HostConnectionDemux>>>,
    worker_task: Option<JoinHandle<()>>,
}

impl GameServerHandle {
    /// Starts the server using a fresh internal progress channel.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on validation, port conflict, certificate, `iroh`,
    /// listener bind, or Worker registration failure. All partial resources are rolled back.
    pub async fn start(config: GameServerConfig) -> Result<Self, ServerError> {
        let (tx, _rx) = watch::channel(LifecycleSnapshot::default());
        Self::start_with_progress(config, tx).await
    }

    /// Starts the server while publishing every step transition over `progress_tx`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on failure after emitting `StartupPhase::Error` and
    /// releasing any partially bound sockets or endpoints.
    pub async fn start_with_progress(
        config: GameServerConfig,
        progress_tx: watch::Sender<LifecycleSnapshot>,
    ) -> Result<Self, ServerError> {
        let emit = |phase, detail: &str| {
            let _ = progress_tx.send(LifecycleSnapshot::new(phase, Some(detail.to_owned())));
        };
        let fail = |err: ServerError| -> ServerError {
            let _ = progress_tx.send(LifecycleSnapshot::error(
                err.user_summary(),
                err.is_user_fixable(),
            ));
            err
        };

        // 1. Validate configuration & probe local ports.
        emit(StartupPhase::CheckingPorts, "Checking local ports...");
        if let Err(err) = validate_config(&config) {
            return Err(fail(err));
        }
        if config.check_ports_before_bind
            && let Err(err) = check_ports_available(config.bind_ip, config.ports)
        {
            return Err(fail(err));
        }

        // 2. Prepare persistent paths & OTG3 TLS 1.1 certificate.
        emit(
            StartupPhase::PreparingCert,
            "Preparing local TLS certificate...",
        );
        let paths = match resolve_paths(config.data_root.as_ref()) {
            Ok(p) => p,
            Err(err) => return Err(fail(err)),
        };
        let identity = match ServerIdentity::load_or_generate(&paths.pki_dir()) {
            Ok(id) => Arc::new(id),
            Err(err) => return Err(fail(ServerError::CertificateInit(err.to_string()))),
        };

        // 3. Bind encrypted iroh endpoint.
        emit(
            StartupPhase::StartingIroh,
            "Starting encrypted iroh tunnel...",
        );
        let iroh_node =
            match start_iroh(&paths, config.iroh_config, config.wait_for_iroh_online).await {
                Ok(node) => Arc::new(node),
                Err(err) => return Err(fail(err)),
            };

        // 4. Bind all 5 local protocol listeners atomically (rollback iroh on failure).
        emit(
            StartupPhase::BindingListeners,
            "Binding protocol listeners...",
        );
        let bound_sockets = match bind_all_listeners(config.bind_ip, config.ports).await {
            Ok(sockets) => sockets,
            Err(err) => {
                iroh_node.endpoint().close().await;
                return Err(fail(err));
            }
        };
        let bound_addrs = bound_sockets.addrs;

        let shutdown_token = ShutdownToken::new();
        let mesh = Arc::new(PeerMeshRouter::new());
        let demux_handles = Arc::new(Mutex::new(Vec::new()));

        let listener_tasks = spawn_protocol_tasks(
            bound_sockets,
            Arc::clone(&identity),
            Arc::clone(&iroh_node),
            Arc::clone(&mesh),
            Arc::clone(&demux_handles),
            config.host_gameplay_udp,
            shutdown_token.clone(),
        );

        // 5. Optionally register with Cloudflare Worker directory & start 1-minute heartbeat.
        let worker_task = if let Some(worker_cfg) = config.worker_sync {
            emit(
                StartupPhase::RegisteringWorker,
                "Registering with online directory...",
            );
            match start_worker_sync(
                worker_cfg,
                iroh_node.endpoint_info(),
                shutdown_token.clone(),
            )
            .await
            {
                Ok(task) => Some(task),
                Err(err) => {
                    abort_startup(&shutdown_token, listener_tasks, &iroh_node).await;
                    return Err(fail(err));
                }
            }
        } else {
            None
        };

        emit(StartupPhase::Running, "Server is online and ready.");
        Ok(Self {
            bound_addrs,
            iroh_node,
            mesh,
            shutdown_token,
            progress_tx,
            listener_tasks,
            demux_handles,
            worker_task,
        })
    }

    /// Returns the actual local addresses bound by all 5 protocol listeners.
    #[must_use]
    pub const fn bound_addrs(&self) -> BoundServerAddrs {
        self.bound_addrs
    }

    /// Returns the active `iroh` endpoint information advertised to clients and the Worker.
    #[must_use]
    pub fn endpoint_info(&self) -> IrohEndpointInfo {
        self.iroh_node.endpoint_info()
    }

    /// Returns a cloned `iroh` [`EndpointAddr`](rr_network::iroh::EndpointAddr)-compatible
    /// reference to the underlying [`IrohNode`].
    #[must_use]
    pub fn iroh_node(&self) -> &IrohNode {
        &self.iroh_node
    }

    /// Returns a cloned handle to the shared [`PeerMeshRouter`].
    #[must_use]
    pub fn mesh(&self) -> Arc<PeerMeshRouter> {
        Arc::clone(&self.mesh)
    }

    /// Gracefully stops all listeners, active `iroh` peer demuxers, Worker heartbeats,
    /// and closes the `iroh` endpoint so zero sockets remain leaked.
    pub async fn shutdown(self) {
        let _ = self.progress_tx.send(LifecycleSnapshot::new(
            StartupPhase::Stopping,
            Some("Shutting down server...".to_owned()),
        ));
        self.shutdown_token.cancel();

        for task in self.listener_tasks {
            task.abort();
            let _ = task.await;
        }

        let demuxes: Vec<HostConnectionDemux> = {
            let mut guard = self.demux_handles.lock().await;
            std::mem::take(&mut *guard)
        };
        for demux in demuxes {
            demux.shutdown().await;
        }

        if let Some(worker_task) = self.worker_task {
            let _ = worker_task.await;
        }

        self.iroh_node.endpoint().close().await;
        let _ = self.progress_tx.send(LifecycleSnapshot::new(
            StartupPhase::Stopped,
            Some("Server stopped.".to_owned()),
        ));
    }
}

struct BoundSockets {
    redirector_tcp: TcpListener,
    blaze_tcp: TcpListener,
    qos_http_tcp: TcpListener,
    qos_udp_primary: Arc<UdpSocket>,
    qos_udp_secondary: Arc<UdpSocket>,
    addrs: BoundServerAddrs,
}

async fn abort_startup(shutdown: &ShutdownToken, tasks: Vec<JoinHandle<()>>, iroh_node: &IrohNode) {
    shutdown.cancel();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    iroh_node.endpoint().close().await;
}

fn validate_config(config: &GameServerConfig) -> Result<(), ServerError> {
    validate_server_name(&config.server_name)
        .map_err(|err| ServerError::InvalidConfig(err.to_string()))?;
    validate_max_players(config.max_players)
        .map_err(|err| ServerError::InvalidConfig(err.to_string()))?;
    if let Some(sync) = &config.worker_sync
        && matches!(sync.mode, WorkerSyncMode::Official { .. })
        && !config.iroh_config.relay_only
    {
        return Err(ServerError::InvalidConfig(
            "official server mode requires iroh relay_only = true".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_paths(data_root: Option<&PathBuf>) -> Result<AppPaths, ServerError> {
    let paths = match data_root {
        Some(root) => AppPaths::from_root(root.clone()),
        None => AppPaths::resolve().map_err(|err| ServerError::Internal(err.to_string()))?,
    };
    paths
        .ensure_dirs()
        .map_err(|err| ServerError::Internal(err.to_string()))?;
    Ok(paths)
}

async fn start_iroh(
    paths: &AppPaths,
    mut cfg: IrohNodeConfig,
    wait_online: bool,
) -> Result<IrohNode, ServerError> {
    if cfg.secret_key.is_none() {
        let secret = load_or_generate_secret_key(paths)
            .map_err(|err| ServerError::NetworkInit(err.to_string()))?;
        cfg.secret_key = Some(secret);
    }
    let node = IrohNode::bind(cfg)
        .await
        .map_err(|err| ServerError::NetworkInit(err.to_string()))?;
    if wait_online {
        node.wait_online()
            .await
            .map_err(|err| ServerError::NetworkInit(err.to_string()))?;
    }
    Ok(node)
}

async fn bind_all_listeners(
    bind_ip: Ipv4Addr,
    ports: ServerPorts,
) -> Result<BoundSockets, ServerError> {
    let redirector_tcp = bind_tcp(bind_ip, ports.redirector_tcp).await?;
    let blaze_tcp = bind_tcp(bind_ip, ports.blaze_tcp).await?;
    let qos_http_tcp = bind_tcp(bind_ip, ports.qos_http_tcp).await?;
    let qos_udp_primary = Arc::new(bind_udp(bind_ip, ports.qos_udp_primary).await?);
    let qos_udp_secondary = Arc::new(bind_udp(bind_ip, ports.qos_udp_secondary).await?);

    let addrs = BoundServerAddrs {
        redirector_tcp: redirector_tcp.local_addr()?,
        blaze_tcp: blaze_tcp.local_addr()?,
        qos_http_tcp: qos_http_tcp.local_addr()?,
        qos_udp_primary: qos_udp_primary.local_addr()?,
        qos_udp_secondary: qos_udp_secondary.local_addr()?,
    };
    Ok(BoundSockets {
        redirector_tcp,
        blaze_tcp,
        qos_http_tcp,
        qos_udp_primary,
        qos_udp_secondary,
        addrs,
    })
}

async fn bind_tcp(bind_ip: Ipv4Addr, port: u16) -> Result<TcpListener, ServerError> {
    let addr = SocketAddrV4::new(bind_ip, port);
    TcpListener::bind(addr)
        .await
        .map_err(|err| map_bind_err(port, PortProtocol::Tcp, &err))
}

async fn bind_udp(bind_ip: Ipv4Addr, port: u16) -> Result<UdpSocket, ServerError> {
    let addr = SocketAddrV4::new(bind_ip, port);
    UdpSocket::bind(addr)
        .await
        .map_err(|err| map_bind_err(port, PortProtocol::Udp, &err))
}

fn map_bind_err(port: u16, protocol: PortProtocol, err: &std::io::Error) -> ServerError {
    if err.kind() == std::io::ErrorKind::AddrInUse {
        ServerError::PortInUse {
            port,
            protocol,
            blocker: crate::ports::identify_port_blocker(port, protocol),
        }
    } else {
        ServerError::ListenerBind {
            port,
            protocol,
            detail: err.to_string(),
        }
    }
}

async fn start_worker_sync(
    cfg: WorkerHeartbeatConfig,
    endpoint: IrohEndpointInfo,
    shutdown: ShutdownToken,
) -> Result<JoinHandle<()>, ServerError> {
    let client = WorkerSyncClient::new(cfg.worker_base_url)?;
    let handle = client.register_initial(&cfg.mode, &endpoint).await?;
    tracing::info!(
        server_id = %handle.server_id,
        official = handle.is_official,
        "registered server with Worker directory"
    );
    Ok(spawn_heartbeat_loop(
        client,
        handle,
        cfg.mode,
        endpoint,
        cfg.heartbeat_interval,
        shutdown,
    ))
}

fn spawn_protocol_tasks(
    sockets: BoundSockets,
    identity: Arc<ServerIdentity>,
    iroh_node: Arc<IrohNode>,
    mesh: Arc<PeerMeshRouter>,
    demux_handles: Arc<Mutex<Vec<HostConnectionDemux>>>,
    host_gameplay_udp: Option<SocketAddr>,
    shutdown: ShutdownToken,
) -> Vec<JoinHandle<()>> {
    let blaze_port = sockets.addrs.blaze_tcp.port();
    let qos_cfg = QosConfig {
        port: sockets.addrs.qos_udp_primary.port(),
        ..QosConfig::default()
    };
    let core_cfg = BlazeCoreConfig {
        redirector: RedirectorConfig {
            blaze_port,
            ..RedirectorConfig::default()
        },
        qos_port: qos_cfg.port,
        ..BlazeCoreConfig::default()
    };

    let redir_task = spawn_redirector_loop(
        sockets.redirector_tcp,
        Arc::clone(&identity),
        core_cfg.clone(),
        shutdown.clone(),
    );
    let blaze_task = spawn_blaze_loop(sockets.blaze_tcp, identity, core_cfg, shutdown.clone());
    let qos_http_task = spawn_qos_http_loop(sockets.qos_http_tcp, qos_cfg, shutdown.clone());
    let qos_udp1_task = spawn_qos_udp_loop(sockets.qos_udp_primary, qos_cfg, shutdown.clone());
    let qos_udp2_task = spawn_qos_udp_loop(sockets.qos_udp_secondary, qos_cfg, shutdown.clone());
    let iroh_task = spawn_iroh_accept_loop(
        iroh_node,
        sockets.addrs.to_host_upstream_targets(host_gameplay_udp),
        mesh,
        demux_handles,
        shutdown,
    );

    vec![
        redir_task,
        blaze_task,
        qos_http_task,
        qos_udp1_task,
        qos_udp2_task,
        iroh_task,
    ]
}

fn spawn_redirector_loop(
    listener: TcpListener,
    identity: Arc<ServerIdentity>,
    core_cfg: BlazeCoreConfig,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break; };
                    let id = Arc::clone(&identity);
                    let cfg = core_cfg.clone();
                    tokio::spawn(async move {
                        handle_blaze_or_bytevault(stream, peer, id, cfg, false).await;
                    });
                }
            }
        }
    })
}

fn spawn_blaze_loop(
    listener: TcpListener,
    identity: Arc<ServerIdentity>,
    core_cfg: BlazeCoreConfig,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break; };
                    let id = Arc::clone(&identity);
                    let cfg = core_cfg.clone();
                    tokio::spawn(async move {
                        handle_blaze_or_bytevault(stream, peer, id, cfg, true).await;
                    });
                }
            }
        }
    })
}

async fn handle_blaze_or_bytevault(
    stream: TcpStream,
    peer: SocketAddr,
    identity: Arc<ServerIdentity>,
    core_cfg: BlazeCoreConfig,
    allow_bytevault: bool,
) {
    let tls_cfg = TlsServerConfig::default();
    let Ok(mut tls) = accept_tls11_rc4(stream, &identity, &tls_cfg).await else {
        return;
    };
    let Ok(Some(first_chunk)) = tls.read_app_data().await else {
        return;
    };

    if allow_bytevault && is_http_prefix(&first_chunk) {
        let mut bv_state = ByteVaultServerState::new();
        let inventory = DlcInventory::complete_edition();
        let _ =
            serve_bytevault_tls_connection(&mut tls, first_chunk, &mut bv_state, &inventory).await;
        return;
    }

    let client_ip = match peer.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::LOCALHOST),
    };
    let mut router = BlazeCoreRouter::new(core_cfg);
    let mut session = BlazeSessionState::new(client_ip);
    let mut buf = first_chunk;

    loop {
        while let Ok(Some((frame, consumed))) = Fire2Frame::try_decode_prefix(&buf) {
            buf.drain(..consumed);
            if let Ok(Some(outcome)) = router.handle_frame(&mut session, &frame, now_unix_secs()) {
                if let Ok(encoded) = outcome.reply.encode()
                    && tls.write_app_data(&encoded).await.is_err()
                {
                    return;
                }
                for notif in outcome.notifications {
                    if let Ok(encoded) = notif.encode()
                        && tls.write_app_data(&encoded).await.is_err()
                    {
                        return;
                    }
                }
            }
        }
        match tls.read_app_data().await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
            Ok(None) | Err(_) => return,
        }
    }
}

fn spawn_qos_http_loop(
    listener: TcpListener,
    qos_cfg: QosConfig,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, peer)) = accepted else { break; };
                    let peer_ip = match peer.ip() {
                        std::net::IpAddr::V4(v4) => v4,
                        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::LOCALHOST),
                    };
                    tokio::spawn(async move {
                        let _ = serve_qos_http_stream(&mut stream, &qos_cfg, peer_ip).await;
                    });
                }
            }
        }
    })
}

fn spawn_qos_udp_loop(
    socket: Arc<UdpSocket>,
    qos_cfg: QosConfig,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = reply_qos_udp_once(&socket, &qos_cfg) => {}
            }
        }
    })
}

fn spawn_iroh_accept_loop(
    iroh_node: Arc<IrohNode>,
    targets: rr_network::HostUpstreamTargets,
    mesh: Arc<PeerMeshRouter>,
    demux_handles: Arc<Mutex<Vec<HostConnectionDemux>>>,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut next_slot: u16 = 1;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                incoming = iroh_node.accept() => {
                    let Ok(conn) = incoming else { break; };
                    let slot = next_slot;
                    next_slot = next_slot.saturating_add(1).max(1);
                    if let Ok(demux) = HostConnectionDemux::spawn_for_peer(
                        slot,
                        conn,
                        HostDemuxConfig::new(targets),
                        Arc::clone(&mesh),
                    )
                    .await
                    {
                        demux_handles.lock().await.push(demux);
                    }
                }
            }
        }
    })
}

fn now_unix_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}
