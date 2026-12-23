//! HTTPS client for the Cloudflare Worker directory (`60s` refresh and host
//! heartbeat cadences, manual refresh trigger, and parallel latency probing).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue, RETRY_AFTER};
use rr_api_types::{
    ApiError, ApiErrorCode, HealthResponse, HeartbeatRequest, HeartbeatResponse,
    JoinPrivateRequest, JoinResponse, PROTOCOL_VERSION, PublicServersResponse,
    RegisterServerRequest, RegisterServerResponse, ServerEntry, ServerStatus,
    WORKER_HEARTBEAT_INTERVAL_SECS,
};
use rr_network::{BatchPingConfig, IrohNode, PingStatus, RouteKind, ping_public_servers};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use zeroize::Zeroizing;

use crate::error::ClientError;

/// Request header advertising this client's wire protocol version.
pub const PROTOCOL_VERSION_HEADER: &str = "x-rivals-protocol-version";
/// Default HTTP request timeout for Worker calls.
pub const DEFAULT_WORKER_TIMEOUT: Duration = Duration::from_secs(10);
/// Default cadence (`60s` / `1 minute`) between public directory refreshes.
pub const DEFAULT_DIRECTORY_REFRESH_INTERVAL: Duration =
    Duration::from_secs(WORKER_HEARTBEAT_INTERVAL_SECS);

/// Configuration for [`WorkerClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerClientConfig {
    /// Worker origin URL without trailing slash (e.g. `https://api.example.com`).
    pub base_url: String,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Permits `http://` **only** for loopback addresses (`127.0.0.1` / `localhost`)
    /// during local testing. Non-loopback `http://` URLs are always rejected.
    pub allow_insecure_loopback: bool,
}

impl WorkerClientConfig {
    /// Builds a production HTTPS configuration targeting `base_url`.
    #[must_use]
    pub fn https(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            timeout: DEFAULT_WORKER_TIMEOUT,
            allow_insecure_loopback: false,
        }
    }

    /// Builds a loopback-only configuration allowing `http://127.0.0.1` or `http://localhost`
    /// for local mock/Wrangler testing.
    #[must_use]
    pub fn local_test(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            timeout: DEFAULT_WORKER_TIMEOUT,
            allow_insecure_loopback: true,
        }
    }
}

/// Async HTTPS client talking to the Rivals Revive Cloudflare Worker `/api/v1`.
#[derive(Debug, Clone)]
pub struct WorkerClient {
    http: reqwest::Client,
    base_url: String,
}

impl WorkerClient {
    /// Validates `config.base_url` and builds a `rustls`-backed [`WorkerClient`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidConfig`] if the URL scheme is insecure or malformed,
    /// or [`ClientError::Internal`] if constructing the underlying HTTP client fails.
    pub fn new(config: &WorkerClientConfig) -> Result<Self, ClientError> {
        let base_url = config.base_url.trim().trim_end_matches('/').to_owned();
        validate_worker_base_url(&base_url, config.allow_insecure_loopback)?;

        let mut headers = HeaderMap::new();
        let proto_val = HeaderValue::from_str(&PROTOCOL_VERSION.to_string())
            .map_err(|err| ClientError::Internal(err.to_string()))?;
        headers.insert(PROTOCOL_VERSION_HEADER, proto_val);

        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(config.timeout)
            .build()
            .map_err(|err| ClientError::Internal(format!("HTTP client init failed: {err}")))?;

        Ok(Self { http, base_url })
    }

    /// Returns the normalized Worker origin URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Queries `GET /api/v1/health`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on transport, HTTP, or decoding failure.
    pub async fn health(&self) -> Result<HealthResponse, ClientError> {
        let url = format!("{}/api/v1/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        decode_json_response(resp).await
    }

    /// Fetches the active public server directory (`GET /api/v1/servers/public`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on transport, HTTP, rate limiting, or decoding failure.
    pub async fn list_public_servers(&self) -> Result<PublicServersResponse, ClientError> {
        let url = format!("{}/api/v1/servers/public", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        decode_json_response(resp).await
    }

    /// Resolves a password-protected private server (`POST /api/v1/servers/private/join`)
    /// over HTTPS and returns its `iroh` endpoint addressing info.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Validation`], [`ClientError::InvalidPassword`],
    /// [`ClientError::ServerNotFound`], [`ClientError::ServerFull`],
    /// [`ClientError::ProtocolMismatch`], [`ClientError::RateLimited`], or transport errors.
    pub async fn join_private_server(
        &self,
        server_name: &str,
        password: &str,
    ) -> Result<JoinResponse, ClientError> {
        let secret = Zeroizing::new(password.to_owned());
        let req = JoinPrivateRequest {
            server_name: server_name.trim().to_owned(),
            password: secret.as_str().to_owned(),
            protocol_version: PROTOCOL_VERSION,
        };
        req.validate()?;

        let url = format!("{}/api/v1/servers/private/join", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(&req)
            .send()
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        decode_json_response(resp).await
    }

    /// Registers a hosted community server (`POST /api/v1/servers`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Validation`], [`ClientError::ServerNameTaken`],
    /// [`ClientError::RateLimited`], or transport/HTTP errors.
    pub async fn register_server(
        &self,
        req: &RegisterServerRequest,
    ) -> Result<RegisterServerResponse, ClientError> {
        req.validate()?;
        let url = format!("{}/api/v1/servers", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        decode_json_response(resp).await
    }

    /// Renews a hosted community server's directory TTL (`POST /api/v1/servers/{id}/heartbeat`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Validation`], [`ClientError::Unauthorized`],
    /// [`ClientError::ServerNotFound`], or transport/HTTP errors.
    pub async fn send_heartbeat(
        &self,
        server_id: &str,
        host_token: &str,
        req: &HeartbeatRequest,
    ) -> Result<HeartbeatResponse, ClientError> {
        req.validate()?;
        let url = format!("{}/api/v1/servers/{server_id}/heartbeat", self.base_url);
        let auth = format!("Bearer {host_token}");
        let resp = self
            .http
            .post(&url)
            .header(AUTHORIZATION, auth)
            .json(req)
            .send()
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        decode_json_response(resp).await
    }

    /// Removes a hosted community server from the online directory (`DELETE /api/v1/servers/{id}`).
    /// Both `200 OK` and `404 Not Found` (already expired) are treated as success.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Unauthorized`] or transport/HTTP errors.
    pub async fn deregister_server(
        &self,
        server_id: &str,
        host_token: &str,
    ) -> Result<(), ClientError> {
        let url = format!("{}/api/v1/servers/{server_id}", self.base_url);
        let auth = format!("Bearer {host_token}");
        let resp = self
            .http
            .delete(&url)
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|err| ClientError::Transport(err.to_string()))?;
        let status = resp.status();
        if status.is_success() || status.as_u16() == 404 {
            return Ok(());
        }
        let headers = resp.headers().clone();
        let body = resp.text().await.unwrap_or_default();
        Err(map_worker_error(status.as_u16(), &headers, &body))
    }
}

/// Public server entry enriched with the latest latency probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicServerListing {
    /// Directory metadata returned by the Worker.
    pub entry: ServerEntry,
    /// Latest measured ping outcome, if probing is enabled.
    pub ping: Option<PingStatus>,
    /// Observed `iroh` route type during the last probe.
    pub route: RouteKind,
}

/// Latest snapshot published by [`PublicDirectoryMonitor`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicDirectorySnapshot {
    /// Public servers ordered as returned by the Worker (official nodes first).
    pub servers: Vec<PublicServerListing>,
    /// Worker Unix clock timestamp (seconds) from the last successful refresh.
    pub server_time_unix: u64,
    /// Last refresh error message, if the most recent attempt failed.
    pub last_error: Option<String>,
    /// Monotonic counter incremented on every completed refresh cycle.
    pub refresh_count: u64,
}

/// Configuration for [`PublicDirectoryMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicDirectoryMonitorConfig {
    /// Automatic polling interval (defaults to `60s`).
    pub refresh_interval: Duration,
    /// Parallel latency probe settings when `enable_ping_probes` is `true`.
    pub batch_ping: BatchPingConfig,
    /// Enables bounded parallel `iroh` ping probes after each directory fetch.
    pub enable_ping_probes: bool,
}

impl Default for PublicDirectoryMonitorConfig {
    fn default() -> Self {
        Self {
            refresh_interval: DEFAULT_DIRECTORY_REFRESH_INTERVAL,
            batch_ping: BatchPingConfig::default(),
            enable_ping_probes: true,
        }
    }
}

/// Periodic non-blocking poller fetching the public directory every `60s`
/// (with on-demand manual refresh via [`PublicDirectoryMonitor::trigger_refresh`]).
#[derive(Debug)]
pub struct PublicDirectoryMonitor {
    interval: Duration,
    latest_rx: watch::Receiver<PublicDirectorySnapshot>,
    refresh_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl PublicDirectoryMonitor {
    /// Starts polling immediately and then every `config.refresh_interval` (or on manual trigger).
    #[must_use]
    pub fn start(
        worker: WorkerClient,
        probe_node: Option<Arc<IrohNode>>,
        config: PublicDirectoryMonitorConfig,
    ) -> Self {
        let interval = config.refresh_interval.max(Duration::from_millis(1));
        let (latest_tx, latest_rx) = watch::channel(PublicDirectorySnapshot::default());
        let refresh_notify = Arc::new(Notify::new());
        let refresh_rx = Arc::clone(&refresh_notify);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut refresh_count: u64 = 0;

            loop {
                let manual = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = ticker.tick() => false,
                    () = refresh_rx.notified() => true,
                };
                let fetched = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = fetch_and_probe(&worker, probe_node.as_deref(), config) => res,
                };
                refresh_count = refresh_count.saturating_add(1);
                let mut next = latest_tx.borrow().clone();
                next.refresh_count = refresh_count;
                match fetched {
                    Ok((servers, server_time_unix)) => {
                        next.servers = servers;
                        next.server_time_unix = server_time_unix;
                        next.last_error = None;
                    }
                    Err(err) => {
                        next.last_error = Some(err.user_summary());
                    }
                }
                let _ = latest_tx.send(next);
                if manual {
                    ticker.reset();
                }
            }
        });

        Self {
            interval,
            latest_rx,
            refresh_notify,
            shutdown_tx,
            task,
        }
    }

    /// Triggers an immediate directory refresh and resets the periodic `60s` interval.
    pub fn trigger_refresh(&self) {
        self.refresh_notify.notify_one();
    }

    /// Returns the configured refresh interval (`60s` by default).
    #[must_use]
    pub const fn refresh_interval(&self) -> Duration {
        self.interval
    }

    /// Subscribes to updated [`PublicDirectorySnapshot`] values.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<PublicDirectorySnapshot> {
        self.latest_rx.clone()
    }

    /// Returns the latest snapshot without awaiting.
    #[must_use]
    pub fn latest(&self) -> PublicDirectorySnapshot {
        self.latest_rx.borrow().clone()
    }

    /// Stops the background polling task cleanly.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

async fn fetch_and_probe(
    worker: &WorkerClient,
    probe_node: Option<&IrohNode>,
    config: PublicDirectoryMonitorConfig,
) -> Result<(Vec<PublicServerListing>, u64), ClientError> {
    let resp = worker.list_public_servers().await?;
    let listings = if config.enable_ping_probes
        && let Some(node) = probe_node
        && !resp.servers.is_empty()
    {
        let pings = ping_public_servers(node, &resp.servers, config.batch_ping).await;
        resp.servers
            .into_iter()
            .zip(pings)
            .map(|(entry, ping)| PublicServerListing {
                entry,
                ping: Some(ping.status),
                route: ping.route,
            })
            .collect()
    } else {
        resp.servers
            .into_iter()
            .map(|entry| PublicServerListing {
                entry,
                ping: None,
                route: RouteKind::Unknown,
            })
            .collect()
    };
    Ok((listings, resp.server_time_unix))
}

/// Callback supplying live `(current_players, status)` values for host heartbeats.
pub type HostStatusProvider = Arc<dyn Fn() -> (u16, ServerStatus) + Send + Sync>;

/// Active host registration maintaining a `60s` heartbeat loop and clean deregistration.
pub struct HostDirectoryHeartbeat {
    server_id: String,
    interval: Duration,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl fmt::Debug for HostDirectoryHeartbeat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDirectoryHeartbeat")
            .field("server_id", &self.server_id)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl HostDirectoryHeartbeat {
    /// Registers `req` with the Worker and spawns the periodic heartbeat renewal loop.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if initial validation or registration fails.
    pub async fn register_and_start(
        worker: WorkerClient,
        req: &RegisterServerRequest,
        interval: Duration,
        provider: HostStatusProvider,
    ) -> Result<Self, ClientError> {
        let registered = worker.register_server(req).await?;
        let server_id = registered.server_id;
        let host_token = Zeroizing::new(registered.host_token);
        let period = interval.max(Duration::from_millis(10));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let id_for_task = server_id.clone();

        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            // Skip immediate tick because registration just created the entry with a fresh TTL.
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = ticker.tick() => {
                        let (current_players, status) = provider();
                        let hb = HeartbeatRequest {
                            current_players,
                            status,
                            endpoint: None,
                        };
                        if let Err(err) = worker
                            .send_heartbeat(&id_for_task, host_token.as_str(), &hb)
                            .await
                        {
                            tracing::warn!(error = %err, server_id = %id_for_task, "host heartbeat failed");
                        }
                    }
                }
            }

            if let Err(err) = worker
                .deregister_server(&id_for_task, host_token.as_str())
                .await
            {
                tracing::warn!(error = %err, server_id = %id_for_task, "host deregistration failed");
            }
        });

        Ok(Self {
            server_id,
            interval: period,
            shutdown_tx,
            task,
        })
    }

    /// Returns the assigned directory server identifier.
    #[must_use]
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// Returns the configured heartbeat interval.
    #[must_use]
    pub const fn heartbeat_interval(&self) -> Duration {
        self.interval
    }

    /// Stops the heartbeat loop and issues a best-effort `DELETE` deregistration request.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

fn validate_worker_base_url(url: &str, allow_insecure_loopback: bool) -> Result<(), ClientError> {
    if url.is_empty() {
        return Err(ClientError::InvalidConfig(
            "worker base URL cannot be empty".to_owned(),
        ));
    }
    if url.starts_with("https://") {
        let host = url
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("");
        if host.is_empty() {
            return Err(ClientError::InvalidConfig(
                "worker base URL is missing a host".to_owned(),
            ));
        }
        return Ok(());
    }
    if allow_insecure_loopback && let Some(rest) = url.strip_prefix("http://") {
        let host_port = rest.split('/').next().unwrap_or("");
        let host = host_port.split(':').next().unwrap_or("");
        if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
            return Ok(());
        }
    }
    Err(ClientError::InvalidConfig(
        "worker base URL must use https:// (http:// is only allowed on loopback for tests)"
            .to_owned(),
    ))
}

async fn decode_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, ClientError> {
    let status = resp.status();
    let headers = resp.headers().clone();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(map_worker_error(status.as_u16(), &headers, &body));
    }
    resp.json::<T>()
        .await
        .map_err(|err| ClientError::Transport(format!("failed to decode JSON response: {err}")))
}

fn map_worker_error(status: u16, headers: &HeaderMap, body: &str) -> ClientError {
    let parsed = serde_json::from_str::<ApiError>(body).ok();
    let retry_header = headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    if let Some(api) = parsed {
        return match api.code {
            ApiErrorCode::InvalidPassword => ClientError::InvalidPassword,
            ApiErrorCode::Banned => ClientError::Banned {
                ea_account_id: String::new(),
                reason: Some(api.message),
            },
            ApiErrorCode::ServerFull => ClientError::ServerFull { current: 0, max: 0 },
            ApiErrorCode::ServerNotFound => ClientError::ServerNotFound(api.message),
            ApiErrorCode::ServerNameTaken => ClientError::ServerNameTaken(api.message),
            ApiErrorCode::ProtocolMismatch => ClientError::ProtocolMismatch {
                expected: PROTOCOL_VERSION,
                got: 0,
            },
            ApiErrorCode::RateLimited => ClientError::RateLimited {
                retry_after_secs: api.retry_after_secs.or(retry_header).unwrap_or(10),
                message: api.message,
            },
            ApiErrorCode::Unauthorized => ClientError::Unauthorized(api.message),
            ApiErrorCode::InvalidRequest | ApiErrorCode::InternalError => ClientError::WorkerHttp {
                status,
                message: api.message,
            },
        };
    }

    match status {
        401 => ClientError::Unauthorized("unauthorized".to_owned()),
        403 => ClientError::InvalidPassword,
        404 => ClientError::ServerNotFound("server not found".to_owned()),
        426 => ClientError::ProtocolMismatch {
            expected: PROTOCOL_VERSION,
            got: 0,
        },
        429 => ClientError::RateLimited {
            retry_after_secs: retry_header.unwrap_or(10),
            message: "rate limited".to_owned(),
        },
        _ => ClientError::WorkerHttp {
            status,
            message: format!("unexpected HTTP status {status}"),
        },
    }
}
