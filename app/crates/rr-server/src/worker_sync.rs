//! Cloudflare Worker directory synchronization (`1-minute` heartbeat loop,
//! registration, and best-effort deregistration on shutdown).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use rr_api_types::{
    HeartbeatRequest, HeartbeatResponse, IrohEndpointInfo, PROTOCOL_VERSION, RegisterServerRequest,
    RegisterServerResponse, ServerStatus, ServerVisibility, WORKER_HEARTBEAT_INTERVAL_SECS,
    is_server_full,
};
use serde::Serialize;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::error::ServerError;
use crate::lifecycle::ShutdownToken;

const PROTOCOL_HEADER: &str = "x-rivals-protocol-version";
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Lock-free callback supplying live `(online_players, active_sessions)` counts
/// for each periodic Worker heartbeat.
pub type StatsProvider = Arc<dyn Fn() -> (u16, u16) + Send + Sync>;

/// Callback reporting whether the most recent Worker heartbeat succeeded (`true`) or failed (`false`).
pub type HealthCallback = Arc<dyn Fn(bool) + Send + Sync>;

/// Operating mode determining which Worker endpoint receives heartbeats.
#[derive(Clone)]
pub enum WorkerSyncMode {
    /// Official permanent `--relay-only` public server managed by the Durable Object.
    Official {
        /// Stable `off_<slug>` identifier.
        server_id: String,
        /// Display name shown in the public listing.
        server_name: String,
        /// Maximum server player capacity (`0` = unlimited across sessions).
        max_players: u16,
        /// Secret bearer token matching `OFFICIAL_HOST_TOKEN`.
        official_token: String,
    },
    /// Community public or private server registered in `SERVERS_KV`.
    Community {
        /// Display name chosen by the host.
        server_name: String,
        /// Public listing or password-protected private room.
        visibility: ServerVisibility,
        /// Maximum server player capacity (`0` = unlimited across sessions).
        max_players: u16,
        /// Optional plaintext password sent solely over HTTPS for private rooms.
        password: Option<String>,
    },
}

impl fmt::Debug for WorkerSyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Official {
                server_id,
                server_name,
                max_players,
                ..
            } => f
                .debug_struct("Official")
                .field("server_id", server_id)
                .field("server_name", server_name)
                .field("max_players", max_players)
                .field("official_token", &"[REDACTED]")
                .finish(),
            Self::Community {
                server_name,
                visibility,
                max_players,
                password,
            } => f
                .debug_struct("Community")
                .field("server_name", server_name)
                .field("visibility", visibility)
                .field("max_players", max_players)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .finish(),
        }
    }
}

/// Configuration for registering and renewing a server entry in the Worker directory.
#[derive(Debug, Clone)]
pub struct WorkerHeartbeatConfig {
    /// Worker origin URL without trailing slash (e.g. `https://api.example.com`).
    pub worker_base_url: String,
    /// Official or community registration mode.
    pub mode: WorkerSyncMode,
    /// Heartbeat cadence (defaults to `60s`).
    pub heartbeat_interval: Duration,
}

impl WorkerHeartbeatConfig {
    /// Builds a config using the standard `60s` Worker heartbeat interval.
    #[must_use]
    pub fn new(worker_base_url: impl Into<String>, mode: WorkerSyncMode) -> Self {
        Self {
            worker_base_url: worker_base_url.into().trim_end_matches('/').to_owned(),
            mode,
            heartbeat_interval: Duration::from_secs(WORKER_HEARTBEAT_INTERVAL_SECS),
        }
    }
}

/// Active registration metadata returned after registering with the Worker.
#[derive(Clone)]
pub struct WorkerRegistrationHandle {
    /// Assigned or official server identifier.
    pub server_id: String,
    /// Bearer token authorizing heartbeats and clean deregistration.
    pub bearer_token: String,
    /// Whether this registration targets the official Durable Object endpoints.
    pub is_official: bool,
}

impl fmt::Debug for WorkerRegistrationHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerRegistrationHandle")
            .field("server_id", &self.server_id)
            .field("bearer_token", &"[REDACTED]")
            .field("is_official", &self.is_official)
            .finish()
    }
}

#[derive(Serialize)]
struct OfficialHeartbeatPayload<'a> {
    id: &'a str,
    name: &'a str,
    current_players: u16,
    max_players: u16,
    active_sessions: u16,
    status: ServerStatus,
    endpoint: &'a IrohEndpointInfo,
    protocol_version: u32,
}

/// Lightweight HTTPS client synchronizing server presence with the Cloudflare Worker.
#[derive(Debug, Clone)]
pub struct WorkerSyncClient {
    http: reqwest::Client,
    base_url: String,
}

impl WorkerSyncClient {
    /// Constructs a client configured with `rustls` TLS and the protocol version header.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if constructing the `reqwest` client fails.
    pub fn new(base_url: impl Into<String>) -> Result<Self, ServerError> {
        let mut headers = HeaderMap::new();
        let proto_val = HeaderValue::from_str(&PROTOCOL_VERSION.to_string())
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        headers.insert(PROTOCOL_HEADER, proto_val);

        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .build()
            .map_err(|err| ServerError::Internal(format!("HTTP client init failed: {err}")))?;

        Ok(Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
        })
    }

    /// Performs the initial registration (or first official heartbeat).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::WorkerRegistration`] if the request fails or returns non-2xx.
    pub async fn register_initial(
        &self,
        mode: &WorkerSyncMode,
        endpoint: &IrohEndpointInfo,
    ) -> Result<WorkerRegistrationHandle, ServerError> {
        match mode {
            WorkerSyncMode::Official {
                server_id,
                server_name,
                max_players,
                official_token,
            } => {
                let payload = OfficialHeartbeatPayload {
                    id: server_id,
                    name: server_name,
                    current_players: 0,
                    max_players: *max_players,
                    active_sessions: 0,
                    status: ServerStatus::Online,
                    endpoint,
                    protocol_version: PROTOCOL_VERSION,
                };
                self.post_official_heartbeat(official_token, &payload)
                    .await?;
                Ok(WorkerRegistrationHandle {
                    server_id: server_id.clone(),
                    bearer_token: official_token.clone(),
                    is_official: true,
                })
            }
            WorkerSyncMode::Community {
                server_name,
                visibility,
                max_players,
                password,
            } => {
                let req = RegisterServerRequest {
                    name: server_name.clone(),
                    visibility: *visibility,
                    max_players: *max_players,
                    password: password.clone(),
                    endpoint: endpoint.clone(),
                    protocol_version: PROTOCOL_VERSION,
                };
                let url = format!("{}/api/v1/servers", self.base_url);
                let resp = self
                    .http
                    .post(&url)
                    .json(&req)
                    .send()
                    .await
                    .map_err(|err| ServerError::WorkerRegistration(err.to_string()))?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(ServerError::WorkerRegistration(format!(
                        "HTTP {status}: {body}"
                    )));
                }
                let registered: RegisterServerResponse = resp
                    .json()
                    .await
                    .map_err(|err| ServerError::WorkerRegistration(err.to_string()))?;
                Ok(WorkerRegistrationHandle {
                    server_id: registered.server_id,
                    bearer_token: registered.host_token,
                    is_official: false,
                })
            }
        }
    }

    /// Sends one periodic renewal heartbeat for an active registration.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::WorkerRegistration`] on transport or HTTP error.
    pub async fn send_heartbeat(
        &self,
        handle: &WorkerRegistrationHandle,
        mode: &WorkerSyncMode,
        endpoint: &IrohEndpointInfo,
        current_players: u16,
        active_sessions: u16,
    ) -> Result<HeartbeatResponse, ServerError> {
        match mode {
            WorkerSyncMode::Official {
                server_id,
                server_name,
                max_players,
                official_token,
            } => {
                let status = if is_server_full(current_players, *max_players) {
                    ServerStatus::Full
                } else {
                    ServerStatus::Online
                };
                let payload = OfficialHeartbeatPayload {
                    id: server_id,
                    name: server_name,
                    current_players,
                    max_players: *max_players,
                    active_sessions,
                    status,
                    endpoint,
                    protocol_version: PROTOCOL_VERSION,
                };
                self.post_official_heartbeat(official_token, &payload).await
            }
            WorkerSyncMode::Community { max_players, .. } => {
                let url = format!(
                    "{}/api/v1/servers/{}/heartbeat",
                    self.base_url, handle.server_id
                );
                let status = if is_server_full(current_players, *max_players) {
                    ServerStatus::Full
                } else {
                    ServerStatus::Online
                };
                let payload = HeartbeatRequest {
                    current_players,
                    status,
                    endpoint: Some(endpoint.clone()),
                };
                let auth = format!("Bearer {}", handle.bearer_token);
                let resp = self
                    .http
                    .post(&url)
                    .header(AUTHORIZATION, auth)
                    .json(&payload)
                    .send()
                    .await
                    .map_err(|err| ServerError::WorkerRegistration(err.to_string()))?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(ServerError::WorkerRegistration(format!(
                        "heartbeat HTTP {status}: {body}"
                    )));
                }
                resp.json::<HeartbeatResponse>()
                    .await
                    .map_err(|err| ServerError::WorkerRegistration(err.to_string()))
            }
        }
    }

    /// Best-effort deregistration executed during graceful server shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::WorkerRegistration`] if the request fails or returns non-2xx.
    pub async fn deregister(&self, handle: &WorkerRegistrationHandle) -> Result<(), ServerError> {
        let url = if handle.is_official {
            format!(
                "{}/api/v1/official/servers/{}",
                self.base_url, handle.server_id
            )
        } else {
            format!("{}/api/v1/servers/{}", self.base_url, handle.server_id)
        };
        let auth = format!("Bearer {}", handle.bearer_token);
        let resp = self
            .http
            .delete(&url)
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|err| ServerError::WorkerRegistration(err.to_string()))?;
        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ServerError::WorkerRegistration(format!(
                "deregister HTTP {status}: {body}"
            )));
        }
        Ok(())
    }

    async fn post_official_heartbeat(
        &self,
        official_token: &str,
        payload: &OfficialHeartbeatPayload<'_>,
    ) -> Result<HeartbeatResponse, ServerError> {
        let url = format!("{}/api/v1/official/heartbeat", self.base_url);
        let auth = format!("Bearer {official_token}");
        let resp = self
            .http
            .post(&url)
            .header(AUTHORIZATION, auth)
            .json(payload)
            .send()
            .await
            .map_err(|err| ServerError::WorkerRegistration(err.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ServerError::WorkerRegistration(format!(
                "official heartbeat HTTP {status}: {body}"
            )));
        }
        resp.json::<HeartbeatResponse>()
            .await
            .map_err(|err| ServerError::WorkerRegistration(err.to_string()))
    }
}

/// Spawns the `1-minute` heartbeat renewal loop with zeroed counters and deregisters on shutdown.
#[must_use]
pub fn spawn_heartbeat_loop(
    client: WorkerSyncClient,
    handle: WorkerRegistrationHandle,
    mode: WorkerSyncMode,
    endpoint: IrohEndpointInfo,
    interval: Duration,
    shutdown: ShutdownToken,
) -> JoinHandle<()> {
    spawn_heartbeat_loop_with_stats(
        client,
        handle,
        mode,
        endpoint,
        interval,
        Arc::new(|| (0, 0)),
        shutdown,
    )
}

/// Spawns the `1-minute` heartbeat renewal loop reading live `(players, sessions)`
/// counts from `stats`, and deregisters cleanly on shutdown.
#[must_use]
pub fn spawn_heartbeat_loop_with_stats(
    client: WorkerSyncClient,
    handle: WorkerRegistrationHandle,
    mode: WorkerSyncMode,
    endpoint: IrohEndpointInfo,
    interval: Duration,
    stats: StatsProvider,
    shutdown: ShutdownToken,
) -> JoinHandle<()> {
    spawn_heartbeat_loop_with_health(
        client, handle, mode, endpoint, interval, stats, None, shutdown,
    )
}

/// Spawns the `1-minute` heartbeat renewal loop reading live `(players, sessions)`
/// counts from `stats`, reporting success/failure via `on_health`, and deregistering on shutdown.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn spawn_heartbeat_loop_with_health(
    client: WorkerSyncClient,
    handle: WorkerRegistrationHandle,
    mode: WorkerSyncMode,
    endpoint: IrohEndpointInfo,
    interval: Duration,
    stats: StatsProvider,
    on_health: Option<HealthCallback>,
    mut shutdown: ShutdownToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let period = interval.max(Duration::from_secs(1));
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // Skip immediate tick because registration already performed the initial heartbeat.
        ticker.tick().await;

        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    let (current_players, active_sessions) = stats();
                    match client
                        .send_heartbeat(&handle, &mode, &endpoint, current_players, active_sessions)
                        .await
                    {
                        Ok(_) => {
                            if let Some(cb) = &on_health {
                                cb(true);
                            }
                        }
                        Err(err) => {
                            if let Some(cb) = &on_health {
                                cb(false);
                            }
                            tracing::warn!(error = %err, "worker heartbeat failed");
                        }
                    }
                }
            }
        }

        if let Err(err) = client.deregister(&handle).await {
            tracing::warn!(error = %err, "worker deregistration on shutdown failed");
        }
    })
}
