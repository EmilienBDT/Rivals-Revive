//! Cross-platform `GameServerHandle` orchestrating local protocol listeners
//! (`Redirector`, `Blaze/ByteVault`, `QoS`), the shared multi-session [`LobbyManager`],
//! the incoming `iroh` P2P/DERP node, optional Cloudflare Worker `1-minute` heartbeat
//! sync, and clean shutdown.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rr_api_types::{
    DEFAULT_MAX_PLAYERS, IrohEndpointInfo, validate_max_players, validate_server_name,
};
use rr_core::{AppPaths, LogBuffer};
use rr_network::{
    BlazePeerRegistry, ControlRpcHandler, HostConnectionDemux, HostDemuxConfig, HostPingConfig,
    HostPingMonitor, IrohNode, IrohNodeConfig, NetworkError, PeerMeshRouter,
    load_or_generate_secret_key, probe_endpoint_addr,
};
use rr_protocol::blaze::{BlazeCoreConfig, BlazeCoreRouter, BlazeSessionState, RedirectorConfig};
use rr_protocol::bytevault::{is_http_prefix, serve_bytevault_tls_connection};
use rr_protocol::dlc::DlcInventory;
use rr_protocol::fire2::{Fire2Frame, Fire2MessageType};
use rr_protocol::gamemanager::GameManagerConfig;
use rr_protocol::qos::{QosConfig, reply_qos_udp_once, serve_qos_http_stream};
use rr_protocol::tls::{ServerIdentity, TlsServerConfig, accept_tls11_rc4};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::control::{LobbyCountersCallback, build_control_rpc_handler_with_counters};
use crate::error::{PortProtocol, ServerError};
use crate::lifecycle::{LifecycleSnapshot, ShutdownToken, StartupPhase};
use crate::lobby::{LobbyConfig, LobbyManager};
use crate::moderation::{
    BanRecord, IROH_CLOSE_CODE_BANNED, IROH_CLOSE_CODE_KICKED, ModerationActionResult,
};
use crate::ports::{BoundServerAddrs, ServerPorts, check_ports_available};
use crate::telemetry::{ActivityEvent, ServerTelemetry, ServerTelemetrySnapshot};
use crate::worker_sync::{
    HealthCallback, StatsProvider, WorkerHeartbeatConfig, WorkerSyncClient, WorkerSyncMode,
    spawn_heartbeat_loop_with_health,
};

/// Interval for post-login server-to-client `Blaze` transport keepalive `PING` frames.
/// Keeps `NFS14.exe` from dropping an idle `Blaze` TCP session with error `0x800e0000`.
const BLAZE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Default)]
struct LiveServerCounters {
    online_players: AtomicU16,
    active_sessions: AtomicU16,
}

impl LiveServerCounters {
    fn store(&self, players: u16, sessions: u16) {
        self.online_players.store(players, Ordering::Relaxed);
        self.active_sessions.store(sessions, Ordering::Relaxed);
    }

    fn load(&self) -> (u16, u16) {
        (
            self.online_players.load(Ordering::Relaxed),
            self.active_sessions.load(Ordering::Relaxed),
        )
    }
}

/// Configuration passed to [`GameServerHandle::start`].
#[derive(Debug, Clone)]
pub struct GameServerConfig {
    /// Display name of the hosted server.
    pub server_name: String,
    /// Maximum total server players (`0` = unlimited; each `AllDrive` session caps at `6`).
    pub max_players: u16,
    /// IPv4 address for local listeners (defaults to `127.0.0.1`).
    pub bind_ip: Ipv4Addr,
    /// Local listener ports.
    pub ports: ServerPorts,
    /// Optional port overrides advertised inside `Redirector` and `Util.preAuth`
    /// (useful when co-locating a relay-only server on ephemeral ports behind a
    /// client loopback bridge bound to the standard game ports).
    pub advertised_ports: Option<ServerPorts>,
    /// Optional override for the persistent data directory (PKI, `iroh` key, lobby, stats).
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
    /// Periodic self-ping cadence and timeout (`60s` default, supports manual refresh).
    pub ping_config: HostPingConfig,
    /// When `true`, binds a lightweight probe `iroh` node and runs periodic self-pings.
    pub enable_self_ping: bool,
    /// Optional external [`LogBuffer`] shared with the desktop UI console.
    pub console_buffer: Option<LogBuffer>,
}

impl Default for GameServerConfig {
    fn default() -> Self {
        Self {
            server_name: "Rivals Revive Server".to_owned(),
            max_players: DEFAULT_MAX_PLAYERS,
            bind_ip: Ipv4Addr::LOCALHOST,
            ports: ServerPorts::default(),
            advertised_ports: None,
            data_root: None,
            iroh_config: IrohNodeConfig::default(),
            worker_sync: None,
            wait_for_iroh_online: false,
            check_ports_before_bind: true,
            host_gameplay_udp: None,
            ping_config: HostPingConfig {
                timeout: Duration::from_secs(5),
                ..HostPingConfig::default()
            },
            enable_self_ping: true,
            console_buffer: None,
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
            advertised_ports: None,
            data_root: Some(data_root),
            iroh_config: IrohNodeConfig::local_loopback(),
            worker_sync: None,
            wait_for_iroh_online: false,
            check_ports_before_bind: false,
            host_gameplay_udp: None,
            ping_config: HostPingConfig::default(),
            enable_self_ping: false,
            console_buffer: None,
        }
    }
}

/// Active running server instance supporting cooperative zero-leak shutdown.
#[derive(Debug)]
pub struct GameServerHandle {
    bound_addrs: BoundServerAddrs,
    iroh_node: Arc<IrohNode>,
    mesh: Arc<PeerMeshRouter>,
    lobby: Arc<Mutex<LobbyManager>>,
    counters: Arc<LiveServerCounters>,
    telemetry: Arc<ServerTelemetry>,
    ping_monitor: Option<HostPingMonitor>,
    ping_probe_node: Option<Arc<IrohNode>>,
    ping_forward_task: Option<JoinHandle<()>>,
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
    /// listener bind, lobby initialization, or Worker registration failure.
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
        let fail = |err: ServerError| -> ServerError {
            let _ = progress_tx.send(LifecycleSnapshot::error(
                err.user_summary(),
                err.is_user_fixable(),
            ));
            err
        };

        let (paths, identity, ping_iroh_cfg, iroh_node) =
            match prepare_startup_resources(&config, &progress_tx).await {
                Ok(res) => res,
                Err(err) => return Err(fail(err)),
            };

        let (bound_sockets, core_cfg, telemetry, lobby) = match bind_and_init_lobby(
            config.bind_ip,
            config.ports,
            config.advertised_ports,
            config.max_players,
            config.ping_config.interval.as_secs(),
            config.console_buffer.clone(),
            &paths,
            &progress_tx,
        )
        .await
        {
            Ok(parts) => parts,
            Err(err) => {
                iroh_node.endpoint().close().await;
                return Err(fail(err));
            }
        };
        let bound_addrs = bound_sockets.addrs;

        let counters = Arc::new(LiveServerCounters::default());
        let shutdown_token = ShutdownToken::new();
        let mesh = Arc::new(PeerMeshRouter::new());
        let demux_handles = Arc::new(Mutex::new(Vec::new()));
        let server_name = config.server_name;
        let max_players = config.max_players;

        let listener_tasks = spawn_protocol_tasks(
            bound_sockets,
            core_cfg,
            server_name.clone(),
            Arc::clone(&identity),
            Arc::clone(&iroh_node),
            Arc::clone(&mesh),
            Arc::clone(&lobby),
            Arc::clone(&counters),
            Arc::clone(&demux_handles),
            config.host_gameplay_udp,
            shutdown_token.clone(),
        );

        let worker_task = match start_optional_worker_sync(
            config.worker_sync,
            iroh_node.endpoint_info(),
            &counters,
            &telemetry,
            &shutdown_token,
            &progress_tx,
        )
        .await
        {
            Ok(task) => task,
            Err(err) => {
                abort_startup(&shutdown_token, listener_tasks, &iroh_node).await;
                return Err(fail(err));
            }
        };

        let (ping_monitor, ping_probe_node, ping_forward_task) = start_ping_and_mark_running(
            config.enable_self_ping,
            ping_iroh_cfg,
            iroh_node.endpoint_addr(),
            config.ping_config,
            &telemetry,
            &progress_tx,
            server_name,
            max_players,
        )
        .await;
        Ok(Self {
            bound_addrs,
            iroh_node,
            mesh,
            lobby,
            counters,
            telemetry,
            ping_monitor,
            ping_probe_node,
            ping_forward_task,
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

    /// Returns a reference to the underlying [`IrohNode`].
    #[must_use]
    pub fn iroh_node(&self) -> &IrohNode {
        &self.iroh_node
    }

    /// Returns a cloned handle to the shared [`PeerMeshRouter`].
    #[must_use]
    pub fn mesh(&self) -> Arc<PeerMeshRouter> {
        Arc::clone(&self.mesh)
    }

    /// Returns a cloned handle to the shared multi-session [`LobbyManager`].
    #[must_use]
    pub fn lobby(&self) -> Arc<Mutex<LobbyManager>> {
        Arc::clone(&self.lobby)
    }

    /// Kicks an online player from `Blaze` sessions and closes their `iroh` tunnel.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if `uid` is offline or encoding notifications fails.
    pub async fn kick_player(
        &self,
        uid: i64,
        reason: Option<String>,
    ) -> Result<ModerationActionResult, ServerError> {
        let (result, players, sessions) = {
            let mut mgr = self.lobby.lock().await;
            let res = mgr.kick_player(uid, reason, now_unix_secs())?;
            let (p, s) = mgr.live_counts();
            (res, p, s)
        };
        self.counters.store(players, sessions);
        if let Some(slot) = result.peer_slot {
            self.mesh
                .disconnect_peer(slot, IROH_CLOSE_CODE_KICKED, b"KICKED")
                .await;
        }
        Ok(result)
    }

    /// Bans a player by EA Account ID (encrypted & persistent) and immediately closes
    /// their `Blaze` and `iroh` connections if online.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if no EA ID can be resolved or persistence fails.
    pub async fn ban_player(
        &self,
        uid: i64,
        ea_account_id: Option<String>,
        reason: Option<String>,
    ) -> Result<ModerationActionResult, ServerError> {
        let (result, players, sessions) = {
            let mut mgr = self.lobby.lock().await;
            let res = mgr.ban_player(uid, ea_account_id, reason, now_unix_secs())?;
            let (p, s) = mgr.live_counts();
            (res, p, s)
        };
        self.counters.store(players, sessions);
        if let Some(slot) = result.peer_slot {
            self.mesh
                .disconnect_peer(slot, IROH_CLOSE_CODE_BANNED, b"BANNED")
                .await;
        }
        Ok(result)
    }

    /// Bans an EA Account ID directly (even offline) and expels any matching online player.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on invalid EA ID or persistence failure.
    pub async fn ban_ea_account(
        &self,
        ea_account_id: String,
        persona_ids: Vec<i64>,
        display_name: String,
        reason: Option<String>,
    ) -> Result<ModerationActionResult, ServerError> {
        let (result, players, sessions) = {
            let mut mgr = self.lobby.lock().await;
            let res = mgr.ban_ea_account(
                ea_account_id,
                persona_ids,
                display_name,
                reason,
                now_unix_secs(),
            )?;
            let (p, s) = mgr.live_counts();
            (res, p, s)
        };
        self.counters.store(players, sessions);
        if let Some(slot) = result.peer_slot {
            self.mesh
                .disconnect_peer(slot, IROH_CLOSE_CODE_BANNED, b"BANNED")
                .await;
        }
        Ok(result)
    }

    /// Unbans an EA Account ID and updates the encrypted banlist.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on invalid EA ID or persistence failure.
    pub async fn unban_ea_account(
        &self,
        ea_account_id: &str,
    ) -> Result<Option<BanRecord>, ServerError> {
        self.lobby
            .lock()
            .await
            .unban_ea_account(ea_account_id, now_unix_secs())
    }

    /// Lists all active encrypted ban entries.
    pub async fn list_bans(&self) -> Vec<BanRecord> {
        self.lobby.lock().await.list_bans()
    }

    /// Returns a cloned handle to the real-time [`ServerTelemetry`] hub.
    #[must_use]
    pub fn telemetry(&self) -> Arc<ServerTelemetry> {
        Arc::clone(&self.telemetry)
    }

    /// Captures a complete telemetry snapshot combining status, uptime, ping, and sessions.
    pub async fn telemetry_snapshot(&self) -> ServerTelemetrySnapshot {
        let lobby_snap = self.lobby.lock().await.snapshot();
        self.telemetry.snapshot(&lobby_snap)
    }

    /// Triggers an immediate non-blocking latency self-ping and resets the `1-minute` timer.
    /// Returns `true` when self-ping monitoring is enabled.
    #[must_use]
    pub fn trigger_ping_refresh(&self) -> bool {
        if let Some(monitor) = &self.ping_monitor {
            monitor.trigger_refresh();
            true
        } else {
            false
        }
    }

    /// Returns the configured self-ping interval (`60s` by default).
    #[must_use]
    pub fn ping_interval(&self) -> Duration {
        Duration::from_secs(self.telemetry.ping_interval_secs())
    }

    /// Gracefully stops all listeners, self-ping monitor, migration timer, active `iroh`
    /// peer demuxers, Worker heartbeats, and closes the `iroh` endpoint so zero sockets remain leaked.
    pub async fn shutdown(self) {
        let uptime_secs = self.telemetry.uptime_secs();
        let _ = self.progress_tx.send(LifecycleSnapshot::new(
            StartupPhase::Stopping,
            Some("Shutting down server...".to_owned()),
        ));
        self.shutdown_token.cancel();

        if let Some(monitor) = self.ping_monitor {
            monitor.shutdown().await;
        }
        if let Some(task) = self.ping_forward_task {
            task.abort();
            let _ = task.await;
        }
        if let Some(probe_node) = self.ping_probe_node {
            probe_node.endpoint().close().await;
        }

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
        self.telemetry.mark_stopped();
        let _ = self.progress_tx.send(LifecycleSnapshot::new(
            StartupPhase::Stopped,
            Some("Server stopped.".to_owned()),
        ));
        self.telemetry
            .record_activity(ActivityEvent::ServerStopped {
                uptime_secs,
                at_unix: now_unix_secs(),
            });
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

fn build_core_config(addrs: &BoundServerAddrs, advertised_ports: Option<ServerPorts>) -> BlazeCoreConfig {
    let blaze_port = advertised_ports.map_or(addrs.blaze_tcp.port(), |p| p.blaze_tcp);
    let qos_port = advertised_ports.map_or(addrs.qos_udp_primary.port(), |p| p.qos_udp_primary);
    BlazeCoreConfig {
        redirector: RedirectorConfig {
            blaze_port,
            ..RedirectorConfig::default()
        },
        qos_port,
        ..BlazeCoreConfig::default()
    }
}

#[allow(clippy::too_many_arguments)]
async fn bind_and_init_lobby(
    bind_ip: Ipv4Addr,
    ports: ServerPorts,
    advertised_ports: Option<ServerPorts>,
    max_players: u16,
    ping_interval_secs: u64,
    console_buffer: Option<LogBuffer>,
    paths: &AppPaths,
    progress_tx: &watch::Sender<LifecycleSnapshot>,
) -> Result<
    (
        BoundSockets,
        BlazeCoreConfig,
        Arc<ServerTelemetry>,
        Arc<Mutex<LobbyManager>>,
    ),
    ServerError,
> {
    let _ = progress_tx.send(LifecycleSnapshot::new(
        StartupPhase::BindingListeners,
        Some("Binding protocol listeners...".to_owned()),
    ));
    let bound_sockets = bind_all_listeners(bind_ip, ports).await?;
    let core_cfg = build_core_config(&bound_sockets.addrs, advertised_ports);
    let telemetry = Arc::new(ServerTelemetry::new(
        progress_tx.subscribe(),
        ping_interval_secs,
        console_buffer,
    ));
    let lobby = Arc::new(Mutex::new(init_lobby(
        max_players,
        &core_cfg,
        paths,
        &telemetry,
    )?));
    Ok((bound_sockets, core_cfg, telemetry, lobby))
}

fn init_lobby(
    server_max_players: u16,
    core_cfg: &BlazeCoreConfig,
    paths: &AppPaths,
    telemetry: &Arc<ServerTelemetry>,
) -> Result<LobbyManager, ServerError> {
    let mut mgr = LobbyManager::with_app_paths(
        LobbyConfig {
            server_max_players,
            blaze_core: core_cfg.clone(),
            game_manager: GameManagerConfig::default(),
        },
        paths,
    )?;
    mgr.set_telemetry(Arc::clone(telemetry));
    Ok(mgr)
}

fn build_probe_iroh_config(server_cfg: &IrohNodeConfig) -> IrohNodeConfig {
    if server_cfg.local_loopback_only {
        IrohNodeConfig::local_loopback()
    } else if server_cfg.relay_only {
        IrohNodeConfig {
            relay_setting: server_cfg.relay_setting.clone(),
            ..IrohNodeConfig::relay_only()
        }
    } else {
        IrohNodeConfig {
            relay_setting: server_cfg.relay_setting.clone(),
            ..IrohNodeConfig::default()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_ping_and_mark_running(
    enable_self_ping: bool,
    probe_cfg: IrohNodeConfig,
    target_addr: rr_network::EndpointAddr,
    ping_config: HostPingConfig,
    telemetry: &Arc<ServerTelemetry>,
    progress_tx: &watch::Sender<LifecycleSnapshot>,
    server_name: String,
    max_players: u16,
) -> (
    Option<HostPingMonitor>,
    Option<Arc<IrohNode>>,
    Option<JoinHandle<()>>,
) {
    let ping_handles = if enable_self_ping {
        start_self_ping_monitor(probe_cfg, target_addr, ping_config, Arc::clone(telemetry)).await
    } else {
        (None, None, None)
    };
    let _ = progress_tx.send(LifecycleSnapshot::new(
        StartupPhase::Running,
        Some("Server is online and ready.".to_owned()),
    ));
    telemetry.mark_running();
    telemetry.record_activity(ActivityEvent::ServerStarted {
        server_name,
        max_players,
        at_unix: now_unix_secs(),
    });
    ping_handles
}

async fn start_self_ping_monitor(
    probe_cfg: IrohNodeConfig,
    target_addr: rr_network::EndpointAddr,
    ping_config: HostPingConfig,
    telemetry: Arc<ServerTelemetry>,
) -> (
    Option<HostPingMonitor>,
    Option<Arc<IrohNode>>,
    Option<JoinHandle<()>>,
) {
    let is_local_loopback = probe_cfg.local_loopback_only;
    let probe_node = match IrohNode::bind(probe_cfg).await {
        Ok(node) => Arc::new(node),
        Err(err) => {
            tracing::warn!(error = %err, "failed to bind self-ping probe node");
            return (None, None, None);
        }
    };
    if !is_local_loopback {
        let _ = probe_node.wait_online().await;
    }
    let probe_ref = Arc::clone(&probe_node);
    let monitor = HostPingMonitor::start_with_probe(ping_config, move |timeout| {
        let node = Arc::clone(&probe_ref);
        let addr = target_addr.clone();
        async move { probe_endpoint_addr(&node, addr, timeout).await }
    });
    let mut rx = monitor.subscribe();
    let forward = tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            if let Some(sample) = rx.borrow().clone() {
                telemetry.record_ping(sample);
            }
        }
    });
    (Some(monitor), Some(probe_node), Some(forward))
}

async fn abort_startup(shutdown: &ShutdownToken, tasks: Vec<JoinHandle<()>>, iroh_node: &IrohNode) {
    shutdown.cancel();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    iroh_node.endpoint().close().await;
}

async fn prepare_startup_resources(
    config: &GameServerConfig,
    progress_tx: &watch::Sender<LifecycleSnapshot>,
) -> Result<(AppPaths, Arc<ServerIdentity>, IrohNodeConfig, Arc<IrohNode>), ServerError> {
    let _ = progress_tx.send(LifecycleSnapshot::new(
        StartupPhase::CheckingPorts,
        Some("Checking local ports...".to_owned()),
    ));
    preflight_checks(config)?;

    let _ = progress_tx.send(LifecycleSnapshot::new(
        StartupPhase::PreparingCert,
        Some("Preparing local TLS certificate...".to_owned()),
    ));
    let (paths, identity) = prepare_identity(config.data_root.as_ref())?;

    let _ = progress_tx.send(LifecycleSnapshot::new(
        StartupPhase::StartingIroh,
        Some("Starting encrypted iroh tunnel...".to_owned()),
    ));
    let ping_iroh_cfg = build_probe_iroh_config(&config.iroh_config);
    let iroh_node = Arc::new(
        start_iroh(
            &paths,
            config.iroh_config.clone(),
            config.wait_for_iroh_online,
        )
        .await?,
    );
    Ok((paths, identity, ping_iroh_cfg, iroh_node))
}

fn preflight_checks(config: &GameServerConfig) -> Result<(), ServerError> {
    validate_config(config)?;
    if config.check_ports_before_bind {
        check_ports_available(config.bind_ip, config.ports)?;
    }
    Ok(())
}

fn prepare_identity(
    data_root: Option<&PathBuf>,
) -> Result<(AppPaths, Arc<ServerIdentity>), ServerError> {
    let paths = resolve_paths(data_root)?;
    let identity = ServerIdentity::load_or_generate(&paths.pki_dir())
        .map_err(|err| ServerError::CertificateInit(err.to_string()))?;
    Ok((paths, Arc::new(identity)))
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

async fn start_optional_worker_sync(
    worker_sync: Option<WorkerHeartbeatConfig>,
    endpoint: IrohEndpointInfo,
    counters: &Arc<LiveServerCounters>,
    telemetry: &Arc<ServerTelemetry>,
    shutdown: &ShutdownToken,
    progress_tx: &watch::Sender<LifecycleSnapshot>,
) -> Result<Option<JoinHandle<()>>, ServerError> {
    let Some(worker_cfg) = worker_sync else {
        return Ok(None);
    };
    let _ = progress_tx.send(LifecycleSnapshot::new(
        StartupPhase::RegisteringWorker,
        Some("Registering with online directory...".to_owned()),
    ));
    let c = Arc::clone(counters);
    let stats_provider: StatsProvider = Arc::new(move || c.load());
    let t = Arc::clone(telemetry);
    let on_health: HealthCallback = Arc::new(move |healthy| t.set_worker_degraded(!healthy));
    start_worker_sync(
        worker_cfg,
        endpoint,
        stats_provider,
        Some(on_health),
        shutdown.clone(),
    )
    .await
    .map(Some)
}

async fn start_worker_sync(
    cfg: WorkerHeartbeatConfig,
    endpoint: IrohEndpointInfo,
    stats: StatsProvider,
    on_health: Option<HealthCallback>,
    shutdown: ShutdownToken,
) -> Result<JoinHandle<()>, ServerError> {
    let client = WorkerSyncClient::new(cfg.worker_base_url)?;
    let handle = client.register_initial(&cfg.mode, &endpoint).await?;
    tracing::info!(
        server_id = %handle.server_id,
        official = handle.is_official,
        "registered server with Worker directory"
    );
    Ok(spawn_heartbeat_loop_with_health(
        client,
        handle,
        cfg.mode,
        endpoint,
        cfg.heartbeat_interval,
        stats,
        on_health,
        shutdown,
    ))
}

#[allow(clippy::too_many_arguments)]
fn spawn_protocol_tasks(
    sockets: BoundSockets,
    core_cfg: BlazeCoreConfig,
    server_name: String,
    identity: Arc<ServerIdentity>,
    iroh_node: Arc<IrohNode>,
    mesh: Arc<PeerMeshRouter>,
    lobby: Arc<Mutex<LobbyManager>>,
    counters: Arc<LiveServerCounters>,
    demux_handles: Arc<Mutex<Vec<HostConnectionDemux>>>,
    host_gameplay_udp: Option<SocketAddr>,
    shutdown: ShutdownToken,
) -> Vec<JoinHandle<()>> {
    let qos_cfg = QosConfig {
        port: core_cfg.qos_port,
        ..QosConfig::default()
    };
    let blaze_registry = Arc::new(BlazePeerRegistry::new());
    let cnt_for_cb = Arc::clone(&counters);
    let counters_cb: LobbyCountersCallback = Arc::new(move |players, sessions| {
        cnt_for_cb.store(players, sessions);
    });
    let control_handler = build_control_rpc_handler_with_counters(
        server_name,
        Arc::clone(&lobby),
        Some(counters_cb),
    );

    let redir_task = spawn_redirector_loop(
        sockets.redirector_tcp,
        Arc::clone(&identity),
        core_cfg,
        shutdown.clone(),
    );
    let blaze_task = spawn_blaze_loop(
        sockets.blaze_tcp,
        identity,
        Arc::clone(&lobby),
        Arc::clone(&counters),
        Arc::clone(&blaze_registry),
        shutdown.clone(),
    );
    let migration_task = spawn_migration_timer_loop(
        Arc::clone(&lobby),
        Arc::clone(&counters),
        shutdown.clone(),
    );
    let qos_http_task = spawn_qos_http_loop(sockets.qos_http_tcp, qos_cfg, shutdown.clone());
    let qos_udp1_task = spawn_qos_udp_loop(sockets.qos_udp_primary, qos_cfg, shutdown.clone());
    let qos_udp2_task = spawn_qos_udp_loop(sockets.qos_udp_secondary, qos_cfg, shutdown.clone());
    let iroh_task = spawn_iroh_accept_loop(
        iroh_node,
        sockets.addrs.to_host_upstream_targets(host_gameplay_udp),
        mesh,
        control_handler,
        blaze_registry,
        lobby,
        counters,
        demux_handles,
        shutdown,
    );

    vec![
        redir_task,
        blaze_task,
        migration_task,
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
                        handle_redirector_connection(stream, peer, id, cfg).await;
                    });
                }
            }
        }
    })
}

async fn handle_redirector_connection(
    stream: TcpStream,
    peer: SocketAddr,
    identity: Arc<ServerIdentity>,
    core_cfg: BlazeCoreConfig,
) {
    let mut tls = match accept_tls11_rc4(stream, &identity, &TlsServerConfig::default()).await {
        Ok(t) => t,
        Err(err) => {
            tracing::warn!(%peer, error = %err, "redirector TLS handshake failed");
            return;
        }
    };
    tracing::debug!(%peer, "redirector TLS session accepted");
    let mut router = BlazeCoreRouter::new(core_cfg);
    let mut session = BlazeSessionState::new(peer_ipv4(peer));
    let mut buf = Vec::new();
    loop {
        match tls.read_app_data().await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
            Ok(None) => {
                tracing::debug!(%peer, "redirector TLS session closed");
                return;
            }
            Err(err) => {
                tracing::debug!(%peer, error = %err, "redirector TLS read ended");
                return;
            }
        }
        loop {
            match Fire2Frame::try_decode_prefix(&buf) {
                Ok(Some((frame, consumed))) => {
                    buf.drain(..consumed);
                    let name = rr_protocol::blaze::rpc_name(frame.component, frame.command);
                    tracing::debug!(
                        %peer,
                        comp = frame.component,
                        cmd = frame.command,
                        seq = frame.seq,
                        rpc = %name,
                        payload_len = frame.payload.len(),
                        "redirector frame received"
                    );
                    if let Ok(Some(outcome)) =
                        router.handle_frame(&mut session, &frame, now_unix_secs())
                        && let Ok(encoded) = outcome.reply.encode()
                        && tls.write_app_data(&encoded).await.is_err()
                    {
                        return;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    tracing::warn!(%peer, error = %err, "redirector Fire2 decode failed");
                    return;
                }
            }
        }
    }
}

fn spawn_blaze_loop(
    listener: TcpListener,
    identity: Arc<ServerIdentity>,
    lobby: Arc<Mutex<LobbyManager>>,
    counters: Arc<LiveServerCounters>,
    blaze_registry: Arc<BlazePeerRegistry>,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break; };
                    let id = Arc::clone(&identity);
                    let mgr = Arc::clone(&lobby);
                    let cnt = Arc::clone(&counters);
                    let reg = Arc::clone(&blaze_registry);
                    tokio::spawn(async move {
                        handle_blaze_or_bytevault(stream, peer, id, mgr, cnt, reg).await;
                    });
                }
            }
        }
    })
}

#[allow(clippy::too_many_lines)]
async fn handle_blaze_or_bytevault(
    stream: TcpStream,
    peer: SocketAddr,
    identity: Arc<ServerIdentity>,
    lobby: Arc<Mutex<LobbyManager>>,
    counters: Arc<LiveServerCounters>,
    blaze_registry: Arc<BlazePeerRegistry>,
) {
    let mut tls = match accept_tls11_rc4(stream, &identity, &TlsServerConfig::default()).await {
        Ok(t) => t,
        Err(err) => {
            tracing::warn!(%peer, error = %err, "blaze/bytevault TLS handshake failed");
            return;
        }
    };
    let first_chunk = match tls.read_app_data().await {
        Ok(Some(chunk)) => chunk,
        Ok(None) => {
            tracing::debug!(%peer, "blaze/bytevault closed before first frame");
            return;
        }
        Err(err) => {
            tracing::debug!(%peer, error = %err, "blaze/bytevault read error on first frame");
            return;
        }
    };

    if is_http_prefix(&first_chunk) {
        tracing::debug!(%peer, len = first_chunk.len(), "bytevault HTTP-over-TLS request");
        let mut bv_state = lobby.lock().await.bytevault_snapshot();
        let inventory = DlcInventory::complete_edition();
        let _ =
            serve_bytevault_tls_connection(&mut tls, first_chunk, &mut bv_state, &inventory).await;
        lobby.lock().await.sync_bytevault_uploads(&bv_state);
        return;
    }

    let peer_slot = blaze_registry.lookup(peer.port()).await;
    tracing::debug!(%peer, ?peer_slot, "blaze TLS session accepted");
    let (notify_tx, mut notify_rx) = mpsc::unbounded_channel::<Fire2Frame>();
    let (disconnect_tx, mut disconnect_rx) = watch::channel(false);
    let mut session = BlazeSessionState::new(peer_ipv4(peer));
    if let Some(slot) = peer_slot {
        lobby.lock().await.attach_blaze_peer(slot, &mut session);
    }
    let mut buf = first_chunk;
    let mut ping_seq: u16 = 0;
    let keepalive_sleep = tokio::time::sleep(BLAZE_KEEPALIVE_INTERVAL);
    tokio::pin!(keepalive_sleep);

    'conn: loop {
        loop {
            let (frame, consumed) = match Fire2Frame::try_decode_prefix(&buf) {
                Ok(Some(pair)) => pair,
                Ok(None) => break,
                Err(err) => {
                    tracing::warn!(%peer, error = %err, "blaze Fire2 decode failed");
                    break 'conn;
                }
            };
            buf.drain(..consumed);
            match frame.msg_type {
                Fire2MessageType::Ping => {
                    let pong = Fire2Frame::ping_reply(frame.seq);
                    if write_frame(&mut tls, &pong).await.is_err() {
                        break 'conn;
                    }
                    keepalive_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + BLAZE_KEEPALIVE_INTERVAL);
                    continue;
                }
                Fire2MessageType::PingReply => {
                    tracing::trace!(%peer, seq = frame.seq, "blaze keepalive ping reply received");
                    continue;
                }
                _ => {}
            }
            let rpc = rr_protocol::blaze::rpc_name(frame.component, frame.command);
            tracing::debug!(
                %peer,
                ?peer_slot,
                uid = ?session.uid,
                comp = frame.component,
                cmd = frame.command,
                seq = frame.seq,
                msg_type = ?frame.msg_type,
                %rpc,
                payload_len = frame.payload.len(),
                "blaze frame received"
            );
            let outcome = {
                let mut mgr = lobby.lock().await;
                let res = mgr.handle_blaze_frame_with_disconnect(
                    &mut session,
                    &frame,
                    Some(&notify_tx),
                    Some(&disconnect_tx),
                    now_unix_secs(),
                );
                if res.is_ok()
                    && let (Some(uid), Some(slot)) = (session.uid, peer_slot)
                {
                    mgr.link_uid_to_peer_slot(uid, slot);
                }
                let (players, sessions) = mgr.live_counts();
                counters.store(players, sessions);
                res
            };
            let outcome = match outcome {
                Ok(o) => o,
                Err(err) => {
                    tracing::warn!(%peer, %rpc, error = %err, "blaze frame dispatch failed");
                    break 'conn;
                }
            };
            let mut sent_any = false;
            if let Some(reply) = outcome.reply {
                tracing::debug!(
                    %peer,
                    %rpc,
                    reply_comp = reply.component,
                    reply_cmd = reply.command,
                    reply_seq = reply.seq,
                    reply_len = reply.payload.len(),
                    "blaze reply sent"
                );
                if write_frame(&mut tls, &reply).await.is_err() {
                    break 'conn;
                }
                sent_any = true;
            }
            for notif in outcome.direct_notifications {
                if write_frame(&mut tls, &notif).await.is_err() {
                    break 'conn;
                }
                sent_any = true;
            }
            if !sent_any && frame.msg_type == Fire2MessageType::Request {
                // Mirror native Blaze behavior: acknowledge unhandled RPC requests with an empty
                // reply so the game does not stall until `defaultRequestTimeout` (30s) and drop
                // back to Solo with an EA/Origin connection error.
                tracing::debug!(
                    %peer,
                    comp = frame.component,
                    cmd = frame.command,
                    seq = frame.seq,
                    %rpc,
                    "sending empty acknowledgement for unhandled Blaze RPC"
                );
                let ack = Fire2Frame::reply(frame.component, frame.command, frame.seq, Vec::new());
                if write_frame(&mut tls, &ack).await.is_err() {
                    break 'conn;
                }
                sent_any = true;
            }
            if sent_any {
                keepalive_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + BLAZE_KEEPALIVE_INTERVAL);
            }
        }

        tokio::select! {
            changed = disconnect_rx.changed() => {
                if changed.is_ok() && *disconnect_rx.borrow() {
                    tracing::debug!(%peer, "blaze forced disconnect triggered");
                    break 'conn;
                }
            }
            maybe_notif = notify_rx.recv() => {
                if let Some(notif) = maybe_notif {
                    if write_frame(&mut tls, &notif).await.is_err() {
                        break 'conn;
                    }
                    keepalive_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + BLAZE_KEEPALIVE_INTERVAL);
                }
            }
            () = &mut keepalive_sleep, if session.uid.is_some() => {
                let ping = Fire2Frame::ping(ping_seq);
                tracing::trace!(%peer, uid = ?session.uid, seq = ping_seq, "sending blaze keepalive ping");
                if write_frame(&mut tls, &ping).await.is_err() {
                    break 'conn;
                }
                ping_seq = ping_seq.wrapping_add(1);
                keepalive_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + BLAZE_KEEPALIVE_INTERVAL);
            }
            read_res = tls.read_app_data() => {
                match read_res {
                    Ok(Some(chunk)) => {
                        buf.extend_from_slice(&chunk);
                        keepalive_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + BLAZE_KEEPALIVE_INTERVAL);
                    }
                    Ok(None) => {
                        tracing::debug!(%peer, uid = ?session.uid, "blaze TLS session closed by peer");
                        break 'conn;
                    }
                    Err(err) => {
                        tracing::debug!(%peer, uid = ?session.uid, error = %err, "blaze TLS read error");
                        break 'conn;
                    }
                }
            }
        }
    }

    if let Some(uid) = session.uid {
        let mut mgr = lobby.lock().await;
        let _ = mgr.disconnect_player(uid, now_unix_secs());
        let (players, sessions) = mgr.live_counts();
        counters.store(players, sessions);
    }
}

async fn write_frame(
    tls: &mut rr_protocol::tls::TlsStream<TcpStream>,
    frame: &Fire2Frame,
) -> Result<(), ()> {
    let encoded = frame.encode().map_err(|_| ())?;
    tls.write_app_data(&encoded).await.map_err(|_| ())
}

fn spawn_migration_timer_loop(
    lobby: Arc<Mutex<LobbyManager>>,
    counters: Arc<LiveServerCounters>,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    let mut mgr = lobby.lock().await;
                    let _ = mgr.tick_migrations(now_unix_secs());
                    let (players, sessions) = mgr.live_counts();
                    counters.store(players, sessions);
                }
            }
        }
    })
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
                    let peer_ip = peer_ipv4(peer);
                    tokio::spawn(async move {
                        match serve_qos_http_stream(&mut stream, &qos_cfg, peer_ip).await {
                            Ok(()) => tracing::debug!(%peer, "QoS HTTP request answered"),
                            Err(err) => tracing::debug!(%peer, error = %err, "QoS HTTP request error"),
                        }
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
                res = reply_qos_udp_once(&socket, &qos_cfg) => {
                    match res {
                        Ok((peer, kind)) => tracing::debug!(%peer, ?kind, "QoS UDP probe answered"),
                        Err(err) => tracing::debug!(error = %err, "QoS UDP probe error"),
                    }
                }
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_iroh_accept_loop(
    iroh_node: Arc<IrohNode>,
    targets: rr_network::HostUpstreamTargets,
    mesh: Arc<PeerMeshRouter>,
    control_handler: ControlRpcHandler,
    blaze_registry: Arc<BlazePeerRegistry>,
    lobby: Arc<Mutex<LobbyManager>>,
    counters: Arc<LiveServerCounters>,
    demux_handles: Arc<Mutex<Vec<HostConnectionDemux>>>,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut next_slot: u16 = 1;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                incoming = iroh_node.accept_incoming() => {
                    let incoming = match incoming {
                        Ok(inc) => inc,
                        Err(NetworkError::AcceptClosed) => break,
                        Err(err) => {
                            tracing::debug!(error = %err, "transient iroh accept error; continuing");
                            continue;
                        }
                    };
                    let slot = next_slot;
                    next_slot = next_slot.saturating_add(1).max(1);
                    let mesh_c = Arc::clone(&mesh);
                    let handler_c = Arc::clone(&control_handler);
                    let reg_c = Arc::clone(&blaze_registry);
                    let lobby_c = Arc::clone(&lobby);
                    let cnt_c = Arc::clone(&counters);
                    let demux_c = Arc::clone(&demux_handles);
                    tokio::spawn(async move {
                        let accepting = match incoming.accept() {
                            Ok(acc) => acc,
                            Err(err) => {
                                tracing::debug!(slot, error = %err, "rejected malformed incoming iroh handshake");
                                return;
                            }
                        };
                        let conn = match accepting.await {
                            Ok(c) => c,
                            Err(err) => {
                                tracing::debug!(slot, error = %err, "incoming iroh handshake failed");
                                return;
                            }
                        };
                        let conn_watch = conn.clone();
                        match HostConnectionDemux::spawn_for_peer_with_registry(
                            slot,
                            conn,
                            HostDemuxConfig::new(targets),
                            mesh_c,
                            Some(handler_c),
                            Some(reg_c),
                        )
                        .await
                        {
                            Ok(demux) => {
                                demux_c.lock().await.push(demux);
                                let _ = conn_watch.closed().await;
                                let (players, sessions) = {
                                    let mut mgr = lobby_c.lock().await;
                                    let _ = mgr.disconnect_peer_slot(slot, now_unix_secs());
                                    mgr.live_counts()
                                };
                                cnt_c.store(players, sessions);
                            }
                            Err(err) => {
                                tracing::warn!(slot, error = %err, "failed to spawn host connection demux");
                            }
                        }
                    });
                }
            }
        }
    })
}

fn peer_ipv4(addr: SocketAddr) -> Ipv4Addr {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::LOCALHOST),
    }
}

fn now_unix_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}
