//! Asynchronous non-blocking latency measurement for hosted servers (`60s`
//! cadence with on-demand manual refresh) and public directory listings
//! (parallel bounded batch probes).

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr};
use rr_api_types::{IROH_ALPN, IrohEndpointInfo, SERVER_PING_INTERVAL_SECS, ServerEntry};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::bridge::{
    StreamHeader, TunnelChannel, read_framed_datagram, write_framed_datagram, write_stream_header,
};
use crate::endpoint::IrohNode;
use crate::identity::endpoint_addr_from_info;
use crate::route::{RouteKind, classify_connection_route};

/// Default cadence (`60s` / `1 minute`) between hosted-server ping measurements.
/// On-demand probes can be triggered anytime via [`HostPingMonitor::trigger_refresh`].
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(SERVER_PING_INTERVAL_SECS);
/// Default timeout applied to individual latency probes.
pub const DEFAULT_PING_TIMEOUT: Duration = Duration::from_secs(2);
/// Default maximum number of concurrent probes in a public-server batch.
pub const DEFAULT_BATCH_CONCURRENCY: usize = 16;

const PING_NONCE_LEN: usize = 8;
const PROBE_CLOSE_REASON: &[u8] = b"ping-done";

/// Outcome of a single latency probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PingStatus {
    /// Target responded with a valid echo within the timeout.
    Reachable {
        /// Measured round-trip time in milliseconds.
        rtt_ms: u64,
    },
    /// Target did not respond before the probe deadline elapsed.
    Timeout,
    /// Target could not be reached or returned an invalid probe echo.
    Unreachable(String),
}

impl PingStatus {
    /// Returns the measured RTT in milliseconds when the target is reachable.
    #[must_use]
    pub const fn rtt_ms(&self) -> Option<u64> {
        match self {
            Self::Reachable { rtt_ms } => Some(*rtt_ms),
            Self::Timeout | Self::Unreachable(_) => None,
        }
    }

    /// Returns `true` when the probe succeeded.
    #[must_use]
    pub const fn is_reachable(&self) -> bool {
        matches!(self, Self::Reachable { .. })
    }
}

/// Complete sample captured by a latency probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingSample {
    /// Reachability and RTT outcome.
    pub status: PingStatus,
    /// Observed `iroh` route type during the probe.
    pub route: RouteKind,
    /// Wall-clock Unix timestamp in milliseconds when the sample completed.
    pub measured_at_unix_ms: u64,
}

impl PingSample {
    fn now(status: PingStatus, route: RouteKind) -> Self {
        Self {
            status,
            route,
            measured_at_unix_ms: now_unix_ms(),
        }
    }
}

/// Latency result associated with a directory server identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPingResult {
    /// Identifier of the probed server entry.
    pub server_id: String,
    /// Reachability and RTT outcome.
    pub status: PingStatus,
    /// Observed `iroh` route type during the probe.
    pub route: RouteKind,
}

/// Configuration for [`HostPingMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostPingConfig {
    /// Time between consecutive hosted-server probes (defaults to `60s`).
    pub interval: Duration,
    /// Per-probe deadline.
    pub timeout: Duration,
}

impl Default for HostPingConfig {
    fn default() -> Self {
        Self {
            interval: DEFAULT_PING_INTERVAL,
            timeout: DEFAULT_PING_TIMEOUT,
        }
    }
}

/// Configuration for parallel batch probing of public servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchPingConfig {
    /// Per-server probe deadline (covers dialing plus echo round-trip).
    pub timeout: Duration,
    /// Maximum number of concurrent probes in flight.
    pub max_concurrency: usize,
}

impl Default for BatchPingConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_PING_TIMEOUT,
            max_concurrency: DEFAULT_BATCH_CONCURRENCY,
        }
    }
}

/// Measures round-trip latency over an existing `iroh` [`Connection`] using a
/// [`TunnelChannel::ControlPing`] echo stream with an 8-byte random nonce.
pub async fn probe_connection_rtt(conn: &Connection, timeout: Duration) -> PingSample {
    let mut nonce = [0u8; PING_NONCE_LEN];
    if let Err(err) = getrandom::fill(&mut nonce) {
        return PingSample::now(
            PingStatus::Unreachable(format!("CSPRNG failed: {err}")),
            RouteKind::Unknown,
        );
    }

    let started = Instant::now();
    let probe_fut = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| format!("open ping stream failed: {err}"))?;
        let header = StreamHeader {
            channel: TunnelChannel::ControlPing,
            src_port: 0,
        };
        write_stream_header(&mut send, header)
            .await
            .map_err(|err| err.to_string())?;
        write_framed_datagram(&mut send, &nonce)
            .await
            .map_err(|err| err.to_string())?;
        send.finish()
            .map_err(|err| format!("finish ping stream failed: {err}"))?;
        let echo = read_framed_datagram(&mut recv)
            .await
            .map_err(|err| err.to_string())?;
        if echo.as_deref() != Some(nonce.as_slice()) {
            return Err("ping echo payload mismatch".to_owned());
        }
        Ok::<(), String>(())
    };

    let outcome = tokio::time::timeout(timeout, probe_fut).await;
    let route = classify_connection_route(conn).kind;

    match outcome {
        Ok(Ok(())) => {
            let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            PingSample::now(PingStatus::Reachable { rtt_ms }, route)
        }
        Ok(Err(err)) => PingSample::now(PingStatus::Unreachable(err), route),
        Err(_) => PingSample::now(PingStatus::Timeout, route),
    }
}

/// Opens a temporary `iroh` connection to `addr`, runs a [`ControlPing`](TunnelChannel::ControlPing)
/// probe within `timeout`, and closes the temporary connection cleanly.
pub async fn probe_endpoint_addr(
    node: &IrohNode,
    addr: EndpointAddr,
    timeout: Duration,
) -> PingSample {
    probe_endpoint_addr_with_endpoint(node.endpoint(), addr, timeout).await
}

/// Opens a temporary `iroh` connection to the server described by `info`, runs a
/// latency probe within `timeout`, and closes the connection cleanly.
pub async fn probe_endpoint_info(
    node: &IrohNode,
    info: &IrohEndpointInfo,
    timeout: Duration,
) -> PingSample {
    let addr = match endpoint_addr_from_info(info) {
        Ok(addr) => addr,
        Err(err) => {
            return PingSample::now(PingStatus::Unreachable(err.to_string()), RouteKind::Unknown);
        }
    };
    probe_endpoint_addr_with_endpoint(node.endpoint(), addr, timeout).await
}

async fn probe_endpoint_addr_with_endpoint(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    timeout: Duration,
) -> PingSample {
    let deadline = Instant::now() + timeout;
    let conn = match tokio::time::timeout_at(deadline, endpoint.connect(addr, IROH_ALPN)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            return PingSample::now(PingStatus::Unreachable(err.to_string()), RouteKind::Unknown);
        }
        Err(_) => return PingSample::now(PingStatus::Timeout, RouteKind::Unknown),
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    let sample = if remaining.is_zero() {
        let route = classify_connection_route(&conn).kind;
        PingSample::now(PingStatus::Timeout, route)
    } else {
        probe_connection_rtt(&conn, remaining).await
    };

    conn.close(0u32.into(), PROBE_CLOSE_REASON);
    sample
}

/// Periodic non-blocking monitor that samples hosted-server latency (default `60s`)
/// and supports on-demand manual refresh via [`HostPingMonitor::trigger_refresh`].
#[derive(Debug)]
pub struct HostPingMonitor {
    interval: Duration,
    latest_rx: watch::Receiver<Option<PingSample>>,
    refresh_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl HostPingMonitor {
    /// Starts a periodic monitor executing `probe` immediately and then on every
    /// `config.interval` tick (or immediately when [`HostPingMonitor::trigger_refresh`]
    /// is called) until [`HostPingMonitor::shutdown`] is invoked.
    pub fn start_with_probe<F, Fut>(config: HostPingConfig, mut probe: F) -> Self
    where
        F: FnMut(Duration) -> Fut + Send + 'static,
        Fut: Future<Output = PingSample> + Send + 'static,
    {
        let period = config.interval.max(Duration::from_millis(1));
        let (latest_tx, latest_rx) = watch::channel(None);
        let refresh_notify = Arc::new(Notify::new());
        let refresh_rx = Arc::clone(&refresh_notify);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

            loop {
                let manual = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = ticker.tick() => false,
                    () = refresh_rx.notified() => true,
                };
                let sample = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    s = probe(config.timeout) => s,
                };
                let _ = latest_tx.send(Some(sample));
                if manual {
                    ticker.reset();
                }
            }
        });

        Self {
            interval: period,
            latest_rx,
            refresh_notify,
            shutdown_tx,
            task,
        }
    }

    /// Triggers an immediate non-blocking latency probe and resets the periodic interval.
    pub fn trigger_refresh(&self) {
        self.refresh_notify.notify_one();
    }

    /// Starts a periodic monitor probing an established `iroh` [`Connection`].
    #[must_use]
    pub fn start_for_connection(conn: Connection, config: HostPingConfig) -> Self {
        Self::start_with_probe(config, move |timeout| {
            let conn = conn.clone();
            async move { probe_connection_rtt(&conn, timeout).await }
        })
    }

    /// Returns the effective sampling interval configured for this monitor.
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Returns a watch receiver notified whenever a new [`PingSample`] is captured.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<Option<PingSample>> {
        self.latest_rx.clone()
    }

    /// Returns the most recently recorded [`PingSample`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<PingSample> {
        self.latest_rx.borrow().clone()
    }

    /// Stops the background monitoring task and waits for it to exit cleanly.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Executes latency probes concurrently with bounded parallelism, preserving input
/// order and isolating per-target timeouts and failures.
pub async fn measure_batch_parallel<T, F, Fut>(
    targets: Vec<(String, T)>,
    config: BatchPingConfig,
    probe: F,
) -> Vec<ServerPingResult>
where
    T: Send + 'static,
    F: Fn(T, Duration) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = PingSample> + Send + 'static,
{
    if targets.is_empty() {
        return Vec::new();
    }

    let count = targets.len();
    let sem = Arc::new(Semaphore::new(config.max_concurrency.max(1)));
    let probe = Arc::new(probe);
    let mut handles = Vec::with_capacity(count);

    for (idx, (server_id, target)) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let probe = Arc::clone(&probe);
        let timeout = config.timeout;

        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return (
                    idx,
                    ServerPingResult {
                        server_id,
                        status: PingStatus::Unreachable("batch scheduler closed".to_owned()),
                        route: RouteKind::Unknown,
                    },
                );
            };
            let sample = match tokio::time::timeout(timeout, probe(target, timeout)).await {
                Ok(sample) => sample,
                Err(_) => PingSample::now(PingStatus::Timeout, RouteKind::Unknown),
            };
            (
                idx,
                ServerPingResult {
                    server_id,
                    status: sample.status,
                    route: sample.route,
                },
            )
        }));
    }

    let mut ordered: Vec<Option<ServerPingResult>> = vec![None; count];
    for (fallback_idx, handle) in handles.into_iter().enumerate() {
        match handle.await {
            Ok((idx, result)) => {
                if let Some(slot) = ordered.get_mut(idx) {
                    *slot = Some(result);
                }
            }
            Err(err) => {
                if let Some(slot) = ordered.get_mut(fallback_idx) {
                    *slot = Some(ServerPingResult {
                        server_id: String::new(),
                        status: PingStatus::Unreachable(format!("probe task failed: {err}")),
                        route: RouteKind::Unknown,
                    });
                }
            }
        }
    }

    ordered.into_iter().flatten().collect()
}

/// Probes all public directory entries in parallel using `node`'s `iroh` endpoint,
/// preserving the slice order of `servers`.
pub async fn ping_public_servers(
    node: &IrohNode,
    servers: &[ServerEntry],
    config: BatchPingConfig,
) -> Vec<ServerPingResult> {
    let endpoint = node.endpoint().clone();
    let targets = servers
        .iter()
        .map(|entry| (entry.id.clone(), entry.endpoint.clone()))
        .collect();

    measure_batch_parallel(targets, config, move |info, timeout| {
        let endpoint = endpoint.clone();
        async move {
            let addr = match endpoint_addr_from_info(&info) {
                Ok(addr) => addr,
                Err(err) => {
                    return PingSample::now(
                        PingStatus::Unreachable(err.to_string()),
                        RouteKind::Unknown,
                    );
                }
            };
            probe_endpoint_addr_with_endpoint(&endpoint, addr, timeout).await
        }
    })
    .await
}

fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}
