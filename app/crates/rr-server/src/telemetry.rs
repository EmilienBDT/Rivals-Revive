//! Real-time server telemetry: status badges, uptime clock, `1-minute` latency
//! samples (with on-demand manual refresh), structured session/moderation activity
//! history, and a redacted bounded console ring buffer for the Host UI.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rr_api_types::SERVER_PING_INTERVAL_SECS;
use rr_core::{LogBuffer, LogEntry, LogFilter, LogLevel};
use rr_network::PingSample;
use tokio::sync::{broadcast, watch};

use crate::lifecycle::{LifecycleSnapshot, StartupPhase};
use crate::lobby::{LobbySnapshot, SessionSummary};
use crate::moderation::ModerationEvent;

/// Maximum number of structured activity events retained in memory.
pub const DEFAULT_ACTIVITY_CAPACITY: usize = 512;
/// Default capacity of the console ring buffer when none is injected externally.
pub const DEFAULT_CONSOLE_CAPACITY: usize = 2_000;

/// High-level status badge shown in the Host UI header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerStatusBadge {
    /// Server is stopped.
    Stopped,
    /// Server is starting up or shutting down.
    Starting,
    /// Server is online and healthy.
    Running,
    /// Server is online, but Worker sync failed or latest latency probe was unreachable.
    Degraded,
    /// Startup or runtime encountered an error.
    Error,
}

impl ServerStatusBadge {
    /// Derives the displayed badge from lifecycle phase, latest ping sample, and Worker health.
    #[must_use]
    pub fn derive(
        phase: StartupPhase,
        latest_ping: Option<&PingSample>,
        worker_degraded: bool,
    ) -> Self {
        match phase {
            StartupPhase::Stopped => Self::Stopped,
            StartupPhase::CheckingPorts
            | StartupPhase::PreparingCert
            | StartupPhase::StartingIroh
            | StartupPhase::BindingListeners
            | StartupPhase::RegisteringWorker
            | StartupPhase::Stopping => Self::Starting,
            StartupPhase::Error => Self::Error,
            StartupPhase::Running => {
                let ping_failed = latest_ping.is_some_and(|sample| !sample.status.is_reachable());
                if worker_degraded || ping_failed {
                    Self::Degraded
                } else {
                    Self::Running
                }
            }
        }
    }
}

/// Structured event recorded in the live server activity feed and console history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivityEvent {
    /// Server finished startup and is ready for connections.
    ServerStarted {
        /// Display name of the hosted server.
        server_name: String,
        /// Configured player cap (`0` = unlimited).
        max_players: u16,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// Server completed graceful shutdown.
    ServerStopped {
        /// Total elapsed uptime in seconds.
        uptime_secs: u64,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A player logged into the server.
    PlayerJoinedServer {
        /// Player `Blaze` UID.
        uid: i64,
        /// Display name.
        display_name: String,
        /// Updated total online player count.
        online_players: u16,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A player disconnected from the server.
    PlayerLeftServer {
        /// Player `Blaze` UID.
        uid: i64,
        /// Display name.
        display_name: String,
        /// Updated total online player count.
        online_players: u16,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A player entered an `AllDrive` session.
    PlayerJoinedSession {
        /// Player `Blaze` UID.
        uid: i64,
        /// Display name.
        display_name: String,
        /// Target session `GID`.
        session_gid: i64,
        /// Total players now seated in that session.
        session_players: usize,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A player exited an `AllDrive` session.
    PlayerLeftSession {
        /// Player `Blaze` UID.
        uid: i64,
        /// Display name.
        display_name: String,
        /// Source session `GID`.
        session_gid: i64,
        /// Remaining players in that session.
        remaining_players: usize,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A new `AllDrive` session was created.
    SessionCreated {
        /// Session `GID`.
        gid: i64,
        /// Session display name.
        name: String,
        /// Whether the session is public.
        is_public: bool,
        /// Creator/host `Blaze` UID.
        host_uid: i64,
        /// Creator/host display name.
        host_name: String,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// An empty or closed `AllDrive` session was destroyed.
    SessionRemoved {
        /// Session `GID`.
        gid: i64,
        /// Session display name.
        name: String,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// Session host ownership migrated to another player.
    HostMigrated {
        /// Session `GID`.
        gid: i64,
        /// Former host UID.
        old_host_uid: i64,
        /// Newly elected host UID.
        new_host_uid: i64,
        /// Newly elected host display name.
        new_host_name: String,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A moderation event occurred (kick, ban, unban, or rejected banned login).
    Moderation(ModerationEvent),
}

impl ActivityEvent {
    /// Formats this event into a concise single-line console log message and severity.
    #[must_use]
    pub fn to_console_line(&self) -> (LogLevel, String) {
        match self {
            Self::ServerStarted {
                server_name,
                max_players,
                ..
            } => {
                let cap = if *max_players == 0 {
                    "unlimited".to_owned()
                } else {
                    max_players.to_string()
                };
                (
                    LogLevel::Info,
                    format!("Server '{server_name}' started (max players: {cap})"),
                )
            }
            Self::ServerStopped { uptime_secs, .. } => (
                LogLevel::Info,
                format!("Server stopped (uptime: {})", format_uptime(*uptime_secs)),
            ),
            Self::PlayerJoinedServer {
                display_name,
                uid,
                online_players,
                ..
            } => (
                LogLevel::Info,
                format!("{display_name} (#{uid}) joined server ({online_players} online)"),
            ),
            Self::PlayerLeftServer {
                display_name,
                uid,
                online_players,
                ..
            } => (
                LogLevel::Info,
                format!("{display_name} (#{uid}) left server ({online_players} online)"),
            ),
            Self::PlayerJoinedSession {
                display_name,
                session_gid,
                session_players,
                ..
            } => (
                LogLevel::Info,
                format!(
                    "{display_name} joined session {session_gid:#x} ({session_players} in session)"
                ),
            ),
            Self::PlayerLeftSession {
                display_name,
                session_gid,
                remaining_players,
                ..
            } => (
                LogLevel::Info,
                format!("{display_name} left session {session_gid:#x} ({remaining_players} left)"),
            ),
            Self::SessionCreated {
                gid,
                name,
                is_public,
                host_name,
                ..
            } => {
                let kind = if *is_public { "public" } else { "private" };
                (
                    LogLevel::Info,
                    format!("Session {gid:#x} '{name}' created ({kind}, host: {host_name})"),
                )
            }
            Self::SessionRemoved { gid, name, .. } => {
                (LogLevel::Info, format!("Session {gid:#x} '{name}' removed"))
            }
            Self::HostMigrated {
                gid,
                old_host_uid,
                new_host_name,
                new_host_uid,
                ..
            } => (
                LogLevel::Warn,
                format!(
                    "Host migrated in session {gid:#x}: #{old_host_uid} -> {new_host_name} (#{new_host_uid})"
                ),
            ),
            Self::Moderation(event) => format_moderation_line(event),
        }
    }
}

fn format_moderation_line(event: &ModerationEvent) -> (LogLevel, String) {
    match event {
        ModerationEvent::PlayerKicked {
            display_name,
            uid,
            reason,
            ..
        } => {
            let suffix = reason
                .as_deref()
                .map_or_else(String::new, |r| format!(" ({r})"));
            (
                LogLevel::Warn,
                format!("Kicked {display_name} (#{uid}){suffix}"),
            )
        }
        ModerationEvent::PlayerBanned {
            display_name,
            ea_account_id,
            reason,
            ..
        } => {
            let suffix = reason
                .as_deref()
                .map_or_else(String::new, |r| format!(" ({r})"));
            (
                LogLevel::Warn,
                format!("Banned {display_name} [EA ID: {ea_account_id}]{suffix}"),
            )
        }
        ModerationEvent::PlayerUnbanned {
            display_name,
            ea_account_id,
            ..
        } => (
            LogLevel::Info,
            format!("Unbanned {display_name} [EA ID: {ea_account_id}]"),
        ),
        ModerationEvent::BannedConnectionRejected {
            matched_ea_id,
            persona_id,
            ..
        } => (
            LogLevel::Warn,
            format!("Rejected banned connection [EA ID: {matched_ea_id}, persona: {persona_id:?}]"),
        ),
    }
}

/// Complete immutable telemetry snapshot consumed by the Host UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTelemetrySnapshot {
    /// Derived status badge (`Stopped`, `Starting`, `Running`, `Degraded`, `Error`).
    pub status: ServerStatusBadge,
    /// Raw lifecycle startup phase.
    pub phase: StartupPhase,
    /// Optional status detail string.
    pub status_detail: Option<String>,
    /// Error summary when `phase == StartupPhase::Error`.
    pub error: Option<String>,
    /// Whether the active error can be resolved by the user directly.
    pub user_fixable_error: bool,
    /// Elapsed server uptime in seconds (`0` when stopped).
    pub uptime_secs: u64,
    /// Most recent server latency probe sample, if available.
    pub latest_ping: Option<PingSample>,
    /// Configured automatic ping cadence in seconds (`60` by default).
    pub ping_interval_secs: u64,
    /// Current online players across all sessions.
    pub online_players: u16,
    /// Configured finite total server cap (`0` = unlimited).
    pub server_max_players: u16,
    /// Active `AllDrive` session count.
    pub active_sessions: u16,
    /// Active session distribution summaries.
    pub sessions: Vec<SessionSummary>,
}

impl ServerTelemetrySnapshot {
    /// Returns the latest measured ping RTT in milliseconds, when reachable.
    #[must_use]
    pub fn ping_ms(&self) -> Option<u64> {
        self.latest_ping.as_ref().and_then(|s| s.status.rtt_ms())
    }
}

/// Formats an elapsed duration in seconds as `HH:MM:SS`.
#[must_use]
pub fn format_uptime(secs: u64) -> String {
    let hours = secs / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

/// Real-time telemetry hub aggregating status, uptime, ping samples, activity feed,
/// and a bounded redacted console ring buffer.
#[derive(Debug)]
pub struct ServerTelemetry {
    lifecycle_rx: watch::Receiver<LifecycleSnapshot>,
    started_at: RwLock<Option<Instant>>,
    worker_degraded: AtomicBool,
    ping_interval_secs: u64,
    ping_tx: watch::Sender<Option<PingSample>>,
    ping_rx: watch::Receiver<Option<PingSample>>,
    activity_capacity: usize,
    activity_history: Mutex<VecDeque<ActivityEvent>>,
    activity_tx: broadcast::Sender<ActivityEvent>,
    console: LogBuffer,
}

impl ServerTelemetry {
    /// Creates a new telemetry hub attached to a lifecycle progress watch channel.
    #[must_use]
    pub fn new(
        lifecycle_rx: watch::Receiver<LifecycleSnapshot>,
        ping_interval_secs: u64,
        console_buffer: Option<LogBuffer>,
    ) -> Self {
        let (ping_tx, ping_rx) = watch::channel(None);
        let (activity_tx, _) = broadcast::channel(256);
        Self {
            lifecycle_rx,
            started_at: RwLock::new(None),
            worker_degraded: AtomicBool::new(false),
            ping_interval_secs: ping_interval_secs.max(1),
            ping_tx,
            ping_rx,
            activity_capacity: DEFAULT_ACTIVITY_CAPACITY,
            activity_history: Mutex::new(VecDeque::with_capacity(64)),
            activity_tx,
            console: console_buffer.unwrap_or_else(|| LogBuffer::new(DEFAULT_CONSOLE_CAPACITY)),
        }
    }

    /// Creates a standalone telemetry hub initialized to `Stopped` with a `60s` ping cadence.
    #[must_use]
    pub fn standalone() -> Self {
        let (_tx, rx) = watch::channel(LifecycleSnapshot::default());
        Self::new(rx, SERVER_PING_INTERVAL_SECS, None)
    }

    /// Starts the monotonic uptime clock.
    pub fn mark_running(&self) {
        if let Ok(mut guard) = self.started_at.write() {
            *guard = Some(Instant::now());
        }
    }

    /// Stops and resets the monotonic uptime clock.
    pub fn mark_stopped(&self) {
        if let Ok(mut guard) = self.started_at.write() {
            *guard = None;
        }
    }

    /// Returns the elapsed uptime since [`Self::mark_running`], or zero if stopped.
    #[must_use]
    pub fn uptime(&self) -> Duration {
        self.started_at
            .read()
            .ok()
            .and_then(|guard| guard.map(|t| t.elapsed()))
            .unwrap_or(Duration::ZERO)
    }

    /// Returns the elapsed uptime in whole seconds.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.uptime().as_secs()
    }

    /// Updates whether the latest Worker directory heartbeat failed.
    pub fn set_worker_degraded(&self, degraded: bool) {
        self.worker_degraded.store(degraded, Ordering::Relaxed);
    }

    /// Returns `true` when Worker directory synchronization is currently degraded.
    #[must_use]
    pub fn is_worker_degraded(&self) -> bool {
        self.worker_degraded.load(Ordering::Relaxed)
    }

    /// Stores and broadcasts a new server latency probe sample.
    pub fn record_ping(&self, sample: PingSample) {
        let _ = self.ping_tx.send(Some(sample));
    }

    /// Returns the latest recorded latency probe sample, if any.
    #[must_use]
    pub fn latest_ping(&self) -> Option<PingSample> {
        self.ping_rx.borrow().clone()
    }

    /// Subscribes to newly recorded latency probe samples.
    #[must_use]
    pub fn subscribe_ping(&self) -> watch::Receiver<Option<PingSample>> {
        self.ping_rx.clone()
    }

    /// Returns the configured periodic ping interval in seconds (`60` by default).
    #[must_use]
    pub const fn ping_interval_secs(&self) -> u64 {
        self.ping_interval_secs
    }

    /// Records a structured activity event in the bounded ring buffer, broadcasts it
    /// to live subscribers, and mirrors a redacted summary into the console buffer.
    pub fn record_activity(&self, event: ActivityEvent) {
        if let Ok(mut history) = self.activity_history.lock() {
            if history.len() >= self.activity_capacity {
                let _ = history.pop_front();
            }
            history.push_back(event.clone());
        }
        let (level, message) = event.to_console_line();
        self.push_console_log(level, "rr_server::activity", message);
        let _ = self.activity_tx.send(event);
    }

    /// Appends a redacted single-line log record directly into the console ring buffer.
    pub fn push_console_log(
        &self,
        level: LogLevel,
        target: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.console.push(LogEntry {
            timestamp_unix_ms: now_unix_ms(),
            level,
            target: target.into(),
            message: message.into(),
        });
    }

    /// Returns a chronological snapshot of recent activity events.
    #[must_use]
    pub fn activity_history(&self) -> Vec<ActivityEvent> {
        self.activity_history
            .lock()
            .map(|h| h.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Subscribes to live activity events.
    #[must_use]
    pub fn subscribe_activity(&self) -> broadcast::Receiver<ActivityEvent> {
        self.activity_tx.subscribe()
    }

    /// Returns a reference to the underlying bounded redacted [`LogBuffer`].
    #[must_use]
    pub const fn console(&self) -> &LogBuffer {
        &self.console
    }

    /// Returns console log entries matching `filter`.
    #[must_use]
    pub fn console_snapshot(&self, filter: &LogFilter) -> Vec<LogEntry> {
        self.console.snapshot(filter)
    }

    /// Clears all buffered console entries while keeping live subscribers connected.
    pub fn clear_console(&self) {
        self.console.clear();
    }

    /// Builds a complete real-time telemetry snapshot combining lifecycle, ping,
    /// uptime, Worker health, and current lobby distribution.
    #[must_use]
    pub fn snapshot(&self, lobby: &LobbySnapshot) -> ServerTelemetrySnapshot {
        let lifecycle = self.lifecycle_rx.borrow().clone();
        let latest_ping = self.latest_ping();
        let status = ServerStatusBadge::derive(
            lifecycle.phase,
            latest_ping.as_ref(),
            self.is_worker_degraded(),
        );
        ServerTelemetrySnapshot {
            status,
            phase: lifecycle.phase,
            status_detail: lifecycle.detail,
            error: lifecycle.error,
            user_fixable_error: lifecycle.user_fixable,
            uptime_secs: self.uptime_secs(),
            latest_ping,
            ping_interval_secs: self.ping_interval_secs,
            online_players: lobby.online_players,
            server_max_players: lobby.server_max_players,
            active_sessions: lobby.active_sessions,
            sessions: lobby.sessions.clone(),
        }
    }
}

fn now_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}
