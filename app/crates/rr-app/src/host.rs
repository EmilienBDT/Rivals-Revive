//! Pure Elm state machine and async runtime bridge for the Host tab.

use std::fmt;
use std::sync::{Arc, OnceLock};

use rr_api_types::{
    ServerVisibility, validate_max_players, validate_password, validate_server_name,
};
use rr_core::{AppConfig, AppPaths, LogEntry, LogFilter, LogLevel};
use rr_server::{
    ActivityEvent, BanRecord, ConnectedPlayerInfo, ErrorActionability, GameServerConfig,
    GameServerHandle, LifecycleSnapshot, ServerStatusBadge, ServerTelemetrySnapshot,
    SessionSummary, StartupPhase, UserRemediation, WorkerHeartbeatConfig, WorkerSyncMode,
};
use tokio::sync::{Mutex, watch};
use zeroize::Zeroizing;

use crate::tray::TrayStatus;

/// Default server display name when hosting a public server.
pub const DEFAULT_PUBLIC_SERVER_NAME: &str = "Rivals Revive Public";
/// Default server display name when hosting a private server.
pub const DEFAULT_PRIVATE_SERVER_NAME: &str = "Rivals Revive Private";
/// Cooldown enforced on every Refresh button to prevent abuse.
pub const REFRESH_COOLDOWN_SECS: u8 = 5;
/// Duration the transient `"Stopped"` status notice remains visible after shutdown.
pub const STOPPED_NOTICE_SECS: u8 = 3;
/// Duration the copy button displays a checkmark after copying.
pub const COPY_FEEDBACK_SECS: u8 = 2;

/// Severity filter applied to the Host console log view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConsoleLevelFilter {
    /// Display all captured log severities.
    #[default]
    All,
    /// Display `INFO` and higher.
    Info,
    /// Display `WARN` and higher.
    Warn,
    /// Display `ERROR` only.
    Error,
}

impl ConsoleLevelFilter {
    /// Converts this UI selector into a [`LogFilter`].
    #[must_use]
    pub fn to_log_filter(self, search: &str) -> LogFilter {
        let min_level = match self {
            Self::All => None,
            Self::Info => Some(LogLevel::Info),
            Self::Warn => Some(LogLevel::Warn),
            Self::Error => Some(LogLevel::Error),
        };
        let trimmed = search.trim();
        LogFilter {
            min_level,
            target_prefix: None,
            search: (!trimmed.is_empty()).then(|| trimmed.to_owned()),
        }
    }
}

/// Target awaiting confirmation in the Ban modal (intentionally without a ban reason).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBanTarget {
    /// Primary `Blaze` UID of the player.
    pub uid: i64,
    /// Display name shown in the confirmation prompt.
    pub display_name: String,
    /// Optional EA Account ID resolved from player metadata.
    pub ea_account_id: Option<String>,
}

/// Actionable host error banner displayed strictly when an error occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostErrorBanner {
    /// Plain-language explanation and remediation instructions.
    pub summary: String,
    /// Structured remediation category powering quick-fix buttons.
    pub remediation: UserRemediation,
    /// `true` when the user can normally resolve the error from the UI.
    pub user_fixable: bool,
}

/// Validated start parameters emitted from [`HostState`] to [`HostRuntime`].
#[derive(Clone, PartialEq, Eq)]
pub struct HostStartRequest {
    /// Trimmed server display name.
    pub server_name: String,
    /// Public or private listing mode.
    pub visibility: ServerVisibility,
    /// Maximum total players (`0` = unlimited).
    pub max_players: u16,
    /// Optional plaintext password sent over HTTPS only for private rooms.
    pub password: Option<Zeroizing<String>>,
    /// Cloudflare Worker directory base URL.
    pub worker_base_url: String,
}

impl fmt::Debug for HostStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostStartRequest")
            .field("server_name", &self.server_name)
            .field("visibility", &self.visibility)
            .field("max_players", &self.max_players)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("worker_base_url", &self.worker_base_url)
            .finish()
    }
}

/// Snapshot pulled periodically from [`HostRuntime`] into [`HostState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRuntimeSnapshot {
    /// Server status, uptime, ping, and session distribution.
    pub telemetry: ServerTelemetrySnapshot,
    /// Recent structured activity events.
    pub activity: Vec<ActivityEvent>,
    /// Active encrypted ban records.
    pub bans: Vec<BanRecord>,
    /// Redacted buffered console entries.
    pub console_entries: Vec<LogEntry>,
    /// Connected player metadata (carrying EA Account IDs for moderation).
    pub players: Vec<ConnectedPlayerInfo>,
}

/// Messages handled by [`HostState::apply`].
#[derive(Debug, Clone)]
pub enum HostMessage {
    /// Switch between Public and Private server visibility.
    SetVisibility(ServerVisibility),
    /// Update the server name input.
    ServerNameChanged(String),
    /// Update the max-players input (digits only).
    MaxPlayersChanged(String),
    /// Update the private server password input.
    PasswordChanged(String),
    /// Toggle plaintext visibility of the private server password.
    ToggleShowPassword,
    /// Copy the private server password to the clipboard.
    CopyPassword,
    /// Validate inputs and start hosting.
    StartClicked,
    /// Open the Stop Server confirmation dialog.
    RequestStop,
    /// Dismiss the Stop Server confirmation dialog without stopping.
    CancelStop,
    /// Confirm stopping the hosted server.
    ConfirmStop,
    /// Trigger an immediate latency ping measurement (subject to 5s cooldown).
    RefreshPingClicked,
    /// Background startup phase transition observed.
    StartupPhaseObserved(LifecycleSnapshot),
    /// Async server startup finished.
    ServerStarted(Result<HostRuntimeSnapshot, HostErrorBanner>),
    /// Async graceful shutdown completed.
    ServerStopped,
    /// Periodic live telemetry snapshot received.
    TelemetryPolled(HostRuntimeSnapshot),
    /// Kick a connected player immediately.
    KickPlayer(i64),
    /// Open the Ban confirmation dialog for a player (no reason input).
    RequestBan(PendingBanTarget),
    /// Dismiss the Ban confirmation dialog.
    CancelBan,
    /// Confirm banning the pending player.
    ConfirmBan,
    /// Remove an EA Account ID from the encrypted banlist.
    UnbanAccount(String),
    /// Moderation operation finished and returned a refreshed snapshot.
    ModerationFinished(Result<HostRuntimeSnapshot, String>),
    /// Show or hide the banlist section.
    ToggleBanlist,
    /// Show or hide the server console/history section.
    ToggleConsole,
    /// Change the console severity filter.
    SetConsoleLevel(ConsoleLevelFilter),
    /// Change the console search text.
    ConsoleSearchChanged(String),
    /// Clear buffered console entries.
    ClearConsole,
    /// Copy visible console lines to the clipboard.
    CopyConsole,
    /// Trigger automatic Windows Defender Firewall configuration.
    FixFirewallClicked,
    /// Firewall quick-fix completed.
    FirewallFixFinished(Result<String, String>),
    /// Switch to Private visibility and dismiss the current error banner.
    SwitchToPrivateAndClearError,
    /// Open the local logs folder in the OS file manager.
    OpenLogsFolder,
}

/// Side effects requested by [`HostState::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEffect {
    /// Persist non-sensitive host settings into `config.json`.
    PersistHostConfig {
        /// Server display name.
        server_name: String,
        /// Public or private visibility.
        visibility: ServerVisibility,
        /// Total player cap (`0` = unlimited).
        max_players: u16,
    },
    /// Start the local game server runtime.
    StartServer(HostStartRequest),
    /// Gracefully stop the active game server runtime.
    StopServer,
    /// Trigger an immediate self-ping probe.
    RefreshPing,
    /// Pull a fresh telemetry snapshot from the active server.
    PollTelemetry,
    /// Kick an online player by `Blaze` UID.
    KickPlayer {
        /// Target player UID.
        uid: i64,
    },
    /// Permanently ban a player by EA Account ID (no reason stored).
    BanPlayer {
        /// Target player UID.
        uid: i64,
        /// Resolved EA Account ID, if available.
        ea_account_id: Option<String>,
    },
    /// Remove an EA Account ID from the encrypted banlist.
    UnbanAccount {
        /// EA Account ID to unban.
        ea_account_id: String,
    },
    /// Clear the server console ring buffer.
    ClearConsole,
    /// Copy text to the system clipboard.
    CopyToClipboard(String),
    /// Create/repair Windows Defender Firewall rules.
    ConfigureFirewall,
    /// Open the logs folder in the OS file manager.
    OpenLogsFolder,
    /// Update the system tray status tooltip.
    SetTrayStatus(TrayStatus),
    /// Automatically connect the local Join client to the newly started hosted server.
    AutoJoinHostedServer {
        /// Display name of the hosted server.
        server_name: String,
    },
}

/// Pure Elm state backing the Host tab.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct HostState {
    /// Selected server visibility (`Public` or `Private`).
    pub visibility: ServerVisibility,
    /// Server name input text.
    pub server_name: String,
    /// `true` once the user typed a custom server name (preserved across visibility switches).
    pub server_name_dirty: bool,
    /// Digits-only text backing the max-players field (`"0"` = unlimited).
    pub max_players_input: String,
    /// Private server password (never persisted in plaintext).
    pub password: Zeroizing<String>,
    /// `true` when the password field displays characters in plaintext.
    pub show_password: bool,
    /// Remaining seconds showing the checkmark on the password copy button.
    pub copied_password_secs: u8,
    /// Current lifecycle phase.
    pub phase: StartupPhase,
    /// High-level status badge.
    pub status_badge: ServerStatusBadge,
    /// Elapsed server uptime in seconds (`0` when stopped).
    pub uptime_secs: u64,
    /// Latest measured latency RTT in milliseconds, when reachable.
    pub latest_ping_ms: Option<u64>,
    /// Remaining cooldown seconds before `Refresh Ping` can be pressed again.
    pub ping_cooldown_secs: u8,
    /// `true` while the Stop Server confirmation dialog is open.
    pub confirm_stop_open: bool,
    /// Remaining seconds showing the transient `"Stopped"` notice after shutdown.
    pub stopped_notice_secs: u8,
    /// Active error banner (shown ONLY when `Some`).
    pub error: Option<HostErrorBanner>,
    /// Transient feedback from quick-fix actions (e.g. firewall rule setup).
    pub remediation_feedback: Option<String>,
    /// Total online players across the server.
    pub online_players: u16,
    /// Configured finite total server cap (`0` = unlimited).
    pub server_max_players: u16,
    /// Active `AllDrive` session count.
    pub active_sessions: u16,
    /// Connected player snapshots (used to attach EA IDs to Ban actions).
    pub players: Vec<ConnectedPlayerInfo>,
    /// Active session distribution summaries.
    pub sessions: Vec<SessionSummary>,
    /// Recent structured server activity events.
    pub activity: Vec<ActivityEvent>,
    /// Active encrypted ban records.
    pub bans: Vec<BanRecord>,
    /// Whether the banlist section is expanded.
    pub show_banlist: bool,
    /// Player awaiting confirmation in the Ban dialog.
    pub pending_ban: Option<PendingBanTarget>,
    /// Whether the console/history section is expanded.
    pub show_console: bool,
    /// Active console severity filter.
    pub console_level: ConsoleLevelFilter,
    /// Active console search filter.
    pub console_search: String,
    /// Buffered redacted console log entries.
    pub console_entries: Vec<LogEntry>,
    /// Remaining seconds showing the checkmark on the console copy button.
    pub copied_console_secs: u8,
}

impl HostState {
    /// Initializes Host form state from persisted non-sensitive [`AppConfig`].
    #[must_use]
    pub fn from_config(config: &AppConfig) -> Self {
        let visibility = config.host.visibility;
        let has_saved_name = !config.host.server_name.trim().is_empty();
        let server_name = if has_saved_name {
            config.host.server_name.clone()
        } else {
            default_server_name(visibility).to_owned()
        };
        Self {
            visibility,
            server_name,
            server_name_dirty: has_saved_name,
            max_players_input: config.host.max_players.to_string(),
            password: Zeroizing::new(String::new()),
            show_password: false,
            copied_password_secs: 0,
            phase: StartupPhase::Stopped,
            status_badge: ServerStatusBadge::Stopped,
            uptime_secs: 0,
            latest_ping_ms: None,
            ping_cooldown_secs: 0,
            confirm_stop_open: false,
            stopped_notice_secs: 0,
            error: None,
            remediation_feedback: None,
            online_players: 0,
            server_max_players: config.host.max_players,
            active_sessions: 0,
            players: Vec::new(),
            sessions: Vec::new(),
            activity: Vec::new(),
            bans: Vec::new(),
            show_banlist: false,
            pending_ban: None,
            show_console: false,
            console_level: ConsoleLevelFilter::All,
            console_search: String::new(),
            console_entries: Vec::new(),
            copied_console_secs: 0,
        }
    }

    /// Returns `true` when the server is actively running (or degraded online).
    #[must_use]
    pub const fn is_running(&self) -> bool {
        matches!(self.phase, StartupPhase::Running)
    }

    /// Returns `true` while startup transitions are in flight (excluding shutdown).
    #[must_use]
    pub const fn is_starting(&self) -> bool {
        matches!(
            self.phase,
            StartupPhase::CheckingPorts
                | StartupPhase::PreparingCert
                | StartupPhase::StartingIroh
                | StartupPhase::BindingListeners
                | StartupPhase::RegisteringWorker
        )
    }

    /// Returns `true` while graceful shutdown is in flight.
    #[must_use]
    pub const fn is_stopping(&self) -> bool {
        matches!(self.phase, StartupPhase::Stopping)
    }

    /// Returns `true` while startup or shutdown transitions are in flight.
    #[must_use]
    pub const fn is_transitioning(&self) -> bool {
        self.is_starting() || self.is_stopping()
    }

    /// Returns `true` when the 1-second timer subscription should stay active.
    #[must_use]
    pub const fn needs_second_tick(&self) -> bool {
        self.is_running()
            || self.is_transitioning()
            || self.ping_cooldown_secs > 0
            || self.stopped_notice_secs > 0
            || self.copied_password_secs > 0
            || self.copied_console_secs > 0
    }

    /// Maps the current lifecycle phase to a `0.0..=1.0` progress bar value.
    #[must_use]
    pub const fn startup_progress(&self) -> f32 {
        match self.phase {
            StartupPhase::CheckingPorts => 0.2,
            StartupPhase::PreparingCert => 0.4,
            StartupPhase::StartingIroh => 0.6,
            StartupPhase::BindingListeners => 0.8,
            StartupPhase::RegisteringWorker => 0.9,
            StartupPhase::Running => 1.0,
            StartupPhase::Stopping => 0.5,
            StartupPhase::Stopped | StartupPhase::Error => 0.0,
        }
    }

    /// Looks up the EA Account ID recorded for an online player UID, if any.
    #[must_use]
    pub fn ea_account_id_for(&self, uid: i64) -> Option<String> {
        self.players
            .iter()
            .find(|p| p.uid == uid)
            .and_then(|p| p.ea_account_id.clone())
    }

    /// Returns console entries matching the active severity and search filters.
    #[must_use]
    pub fn filtered_console_entries(&self) -> Vec<&LogEntry> {
        let filter = self.console_level.to_log_filter(&self.console_search);
        self.console_entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .collect()
    }

    /// Advances cooldowns, transient notices, uptime, and live telemetry polling by 1 second.
    pub fn tick_1s(&mut self) -> Vec<HostEffect> {
        self.ping_cooldown_secs = self.ping_cooldown_secs.saturating_sub(1);
        self.stopped_notice_secs = self.stopped_notice_secs.saturating_sub(1);
        self.copied_password_secs = self.copied_password_secs.saturating_sub(1);
        self.copied_console_secs = self.copied_console_secs.saturating_sub(1);

        if self.is_running() {
            self.uptime_secs = self.uptime_secs.saturating_add(1);
            vec![HostEffect::PollTelemetry]
        } else if self.is_transitioning() {
            vec![HostEffect::PollTelemetry]
        } else {
            Vec::new()
        }
    }

    /// Applies one [`HostMessage`] and returns requested side effects.
    pub fn apply(&mut self, msg: HostMessage, worker_base_url: &str) -> Vec<HostEffect> {
        match msg {
            HostMessage::SetVisibility(vis) => self.handle_set_visibility(vis),
            HostMessage::ServerNameChanged(name) => {
                self.server_name_dirty = !name.trim().is_empty();
                self.server_name = name;
                Vec::new()
            }
            HostMessage::MaxPlayersChanged(raw) => {
                self.max_players_input = raw.chars().filter(char::is_ascii_digit).collect();
                Vec::new()
            }
            HostMessage::PasswordChanged(pwd) => {
                self.password = Zeroizing::new(pwd);
                Vec::new()
            }
            HostMessage::ToggleShowPassword => {
                self.show_password = !self.show_password;
                Vec::new()
            }
            HostMessage::CopyPassword => self.handle_copy_password(),
            HostMessage::StartClicked => self.handle_start_clicked(worker_base_url),
            HostMessage::RequestStop => {
                if self.is_running() || self.is_transitioning() {
                    self.confirm_stop_open = true;
                }
                Vec::new()
            }
            HostMessage::CancelStop => {
                self.confirm_stop_open = false;
                Vec::new()
            }
            HostMessage::ConfirmStop => {
                self.confirm_stop_open = false;
                self.phase = StartupPhase::Stopping;
                vec![HostEffect::StopServer]
            }
            HostMessage::RefreshPingClicked => self.handle_refresh_ping(),
            HostMessage::StartupPhaseObserved(snap) => {
                self.phase = snap.phase;
                self.status_badge = ServerStatusBadge::derive(snap.phase, None, false);
                Vec::new()
            }
            HostMessage::ServerStarted(res) => self.handle_server_started(res),
            HostMessage::ServerStopped => self.handle_server_stopped(),
            HostMessage::TelemetryPolled(snap) => {
                self.apply_snapshot(snap);
                Vec::new()
            }
            HostMessage::KickPlayer(uid) => vec![HostEffect::KickPlayer { uid }],
            HostMessage::RequestBan(target) => {
                self.pending_ban = Some(target);
                Vec::new()
            }
            HostMessage::CancelBan => {
                self.pending_ban = None;
                Vec::new()
            }
            HostMessage::ConfirmBan => self.handle_confirm_ban(),
            HostMessage::UnbanAccount(ea_account_id) => {
                vec![HostEffect::UnbanAccount { ea_account_id }]
            }
            HostMessage::ModerationFinished(res) => self.handle_moderation_finished(res),
            HostMessage::ToggleBanlist => {
                self.show_banlist = !self.show_banlist;
                Vec::new()
            }
            HostMessage::ToggleConsole => {
                self.show_console = !self.show_console;
                Vec::new()
            }
            HostMessage::SetConsoleLevel(level) => {
                self.console_level = level;
                Vec::new()
            }
            HostMessage::ConsoleSearchChanged(search) => {
                self.console_search = search;
                Vec::new()
            }
            HostMessage::ClearConsole => {
                self.console_entries.clear();
                vec![HostEffect::ClearConsole]
            }
            HostMessage::CopyConsole => self.handle_copy_console(),
            HostMessage::FixFirewallClicked => vec![HostEffect::ConfigureFirewall],
            HostMessage::FirewallFixFinished(res) => {
                match res {
                    Ok(msg) => self.remediation_feedback = Some(msg),
                    Err(err) => self.remediation_feedback = Some(err),
                }
                Vec::new()
            }
            HostMessage::SwitchToPrivateAndClearError => {
                let _ = self.handle_set_visibility(ServerVisibility::Private);
                self.error = None;
                Vec::new()
            }
            HostMessage::OpenLogsFolder => vec![HostEffect::OpenLogsFolder],
        }
    }

    fn handle_set_visibility(&mut self, vis: ServerVisibility) -> Vec<HostEffect> {
        if self.is_running() || self.is_transitioning() {
            return Vec::new();
        }
        self.visibility = vis;
        if !self.server_name_dirty {
            default_server_name(vis).clone_into(&mut self.server_name);
        }
        Vec::new()
    }

    fn handle_copy_password(&mut self) -> Vec<HostEffect> {
        if self.password.is_empty() {
            return Vec::new();
        }
        self.copied_password_secs = COPY_FEEDBACK_SECS;
        vec![HostEffect::CopyToClipboard(self.password.as_str().to_owned())]
    }

    fn handle_copy_console(&mut self) -> Vec<HostEffect> {
        let joined = self
            .filtered_console_entries()
            .into_iter()
            .map(LogEntry::format_line)
            .collect::<Vec<_>>()
            .join("\n");
        if joined.is_empty() {
            return Vec::new();
        }
        self.copied_console_secs = COPY_FEEDBACK_SECS;
        vec![HostEffect::CopyToClipboard(joined)]
    }

    fn handle_refresh_ping(&mut self) -> Vec<HostEffect> {
        if !self.is_running() || self.ping_cooldown_secs > 0 {
            return Vec::new();
        }
        self.ping_cooldown_secs = REFRESH_COOLDOWN_SECS;
        vec![HostEffect::RefreshPing]
    }

    fn handle_confirm_ban(&mut self) -> Vec<HostEffect> {
        let Some(target) = self.pending_ban.take() else {
            return Vec::new();
        };
        let ea_account_id = target
            .ea_account_id
            .or_else(|| self.ea_account_id_for(target.uid));
        vec![HostEffect::BanPlayer {
            uid: target.uid,
            ea_account_id,
        }]
    }

    fn handle_moderation_finished(
        &mut self,
        result: Result<HostRuntimeSnapshot, String>,
    ) -> Vec<HostEffect> {
        match result {
            Ok(snapshot) => self.apply_snapshot(snapshot),
            Err(summary) => {
                self.error = Some(HostErrorBanner {
                    summary,
                    remediation: UserRemediation::CheckConfiguration,
                    user_fixable: true,
                });
            }
        }
        Vec::new()
    }

    fn handle_start_clicked(&mut self, worker_base_url: &str) -> Vec<HostEffect> {
        if self.is_running() || self.is_transitioning() {
            return Vec::new();
        }
        let server_name = self.server_name.trim().to_owned();
        if let Err(err) = validate_server_name(&server_name) {
            self.set_config_error(format!("Invalid server name: {err}"));
            return Vec::new();
        }

        let max_players = if self.max_players_input.is_empty() {
            0
        } else if let Ok(n) = self.max_players_input.parse::<u16>() {
            n
        } else {
            self.set_config_error(
                "Maximum players must be a number between 0 and 65535.".to_owned(),
            );
            return Vec::new();
        };
        if let Err(err) = validate_max_players(max_players) {
            self.set_config_error(format!("Invalid maximum players: {err}"));
            return Vec::new();
        }

        let password = if self.visibility == ServerVisibility::Private {
            if self.password.trim().is_empty() {
                self.set_config_error("Please enter a password to start the server.".to_owned());
                return Vec::new();
            }
            if let Err(err) = validate_password(self.password.as_str()) {
                self.set_config_error(format!("Invalid server password: {err}"));
                return Vec::new();
            }
            Some(self.password.clone())
        } else {
            None
        };

        self.error = None;
        self.remediation_feedback = None;
        self.stopped_notice_secs = 0;
        self.confirm_stop_open = false;
        self.phase = StartupPhase::CheckingPorts;
        self.status_badge = ServerStatusBadge::Starting;
        self.server_max_players = max_players;

        vec![
            HostEffect::PersistHostConfig {
                server_name: server_name.clone(),
                visibility: self.visibility,
                max_players,
            },
            HostEffect::StartServer(HostStartRequest {
                server_name,
                visibility: self.visibility,
                max_players,
                password,
                worker_base_url: worker_base_url.to_owned(),
            }),
        ]
    }

    fn handle_server_started(
        &mut self,
        result: Result<HostRuntimeSnapshot, HostErrorBanner>,
    ) -> Vec<HostEffect> {
        match result {
            Ok(snapshot) => {
                self.error = None;
                self.stopped_notice_secs = 0;
                self.apply_snapshot(snapshot);
                vec![
                    HostEffect::SetTrayStatus(TrayStatus::Hosting),
                    HostEffect::AutoJoinHostedServer {
                        server_name: self.server_name.trim().to_owned(),
                    },
                ]
            }
            Err(banner) => {
                self.phase = StartupPhase::Error;
                self.status_badge = ServerStatusBadge::Error;
                self.error = Some(banner);
                vec![HostEffect::SetTrayStatus(TrayStatus::Idle)]
            }
        }
    }

    fn handle_server_stopped(&mut self) -> Vec<HostEffect> {
        self.phase = StartupPhase::Stopped;
        self.status_badge = ServerStatusBadge::Stopped;
        self.uptime_secs = 0;
        self.latest_ping_ms = None;
        self.ping_cooldown_secs = 0;
        self.confirm_stop_open = false;
        self.online_players = 0;
        self.active_sessions = 0;
        self.players.clear();
        self.sessions.clear();
        self.pending_ban = None;
        self.stopped_notice_secs = STOPPED_NOTICE_SECS;
        vec![HostEffect::SetTrayStatus(TrayStatus::Idle)]
    }

    fn apply_snapshot(&mut self, snapshot: HostRuntimeSnapshot) {
        self.phase = snapshot.telemetry.phase;
        self.status_badge = snapshot.telemetry.status;
        self.uptime_secs = snapshot.telemetry.uptime_secs;
        self.latest_ping_ms = snapshot.telemetry.ping_ms();
        self.online_players = snapshot.telemetry.online_players;
        self.server_max_players = snapshot.telemetry.server_max_players;
        self.active_sessions = snapshot.telemetry.active_sessions;
        self.sessions = snapshot.telemetry.sessions;
        self.activity = snapshot.activity;
        self.bans = snapshot.bans;
        self.console_entries = snapshot.console_entries;
        self.players = snapshot.players;
    }

    fn set_config_error(&mut self, summary: String) {
        self.error = Some(HostErrorBanner {
            summary,
            remediation: UserRemediation::CheckConfiguration,
            user_fixable: true,
        });
    }
}

/// Returns the default server display name for `visibility`.
#[must_use]
pub const fn default_server_name(visibility: ServerVisibility) -> &'static str {
    match visibility {
        ServerVisibility::Public => DEFAULT_PUBLIC_SERVER_NAME,
        ServerVisibility::Private => DEFAULT_PRIVATE_SERVER_NAME,
    }
}

struct ActiveHost {
    server_name: String,
    handle: GameServerHandle,
    progress_rx: watch::Receiver<LifecycleSnapshot>,
}

/// Async owner managing the live embedded [`GameServerHandle`].
#[derive(Default)]
pub struct HostRuntime {
    active: Arc<Mutex<Option<ActiveHost>>>,
}

impl fmt::Debug for HostRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRuntime").finish_non_exhaustive()
    }
}

impl HostRuntime {
    /// Creates an empty runtime controller.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts the embedded server from a validated [`HostStartRequest`].
    ///
    /// # Errors
    ///
    /// Returns a classified [`HostErrorBanner`] when startup fails.
    pub async fn start(
        &self,
        paths: AppPaths,
        req: HostStartRequest,
    ) -> Result<HostRuntimeSnapshot, HostErrorBanner> {
        let mut config = GameServerConfig {
            server_name: req.server_name.clone(),
            max_players: req.max_players,
            data_root: Some(paths.root().to_path_buf()),
            // Bind the embedded host listeners on internal ephemeral ports so the local
            // ClientLoopbackBridge can always bind the standard game ports (`42127/14219/17502/17503/3659`)
            // without colliding (`os error 10048`) when joining this server or another server.
            ports: rr_server::ServerPorts::ephemeral(),
            advertised_ports: Some(rr_server::ServerPorts::default()),
            check_ports_before_bind: false,
            ..GameServerConfig::default()
        };
        if !req.worker_base_url.trim().is_empty() {
            config.worker_sync = Some(WorkerHeartbeatConfig::new(
                req.worker_base_url,
                WorkerSyncMode::Community {
                    server_name: req.server_name,
                    visibility: req.visibility,
                    max_players: req.max_players,
                    password: req.password.map(|p| p.as_str().to_owned()),
                },
            ));
        }
        self.start_with_config(config).await
    }

    /// Starts the embedded server using an explicit [`GameServerConfig`] (useful for tests).
    ///
    /// # Errors
    ///
    /// Returns a classified [`HostErrorBanner`] when startup fails.
    pub async fn start_with_config(
        &self,
        config: GameServerConfig,
    ) -> Result<HostRuntimeSnapshot, HostErrorBanner> {
        let server_name = config.server_name.clone();
        let (progress_tx, progress_rx) = watch::channel(LifecycleSnapshot::default());
        let handle = GameServerHandle::start_with_progress(config, progress_tx)
            .await
            .map_err(|err| {
                let (remediation, user_fixable) = match err.actionability() {
                    ErrorActionability::UserFixable { remediation, .. } => (remediation, true),
                    ErrorActionability::InternalSoftware => (UserRemediation::None, false),
                };
                HostErrorBanner {
                    summary: err.user_summary(),
                    remediation,
                    user_fixable,
                }
            })?;

        let snapshot = capture_snapshot(&handle).await;
        let mut guard = self.active.lock().await;
        *guard = Some(ActiveHost {
            server_name,
            handle,
            progress_rx,
        });
        Ok(snapshot)
    }

    /// Returns the active local server's `(name, endpoint_info, endpoint_addr)` when running.
    pub async fn active_local_endpoint(
        &self,
    ) -> Option<(String, rr_api_types::IrohEndpointInfo, rr_network::EndpointAddr)> {
        let guard = self.active.lock().await;
        let host = guard.as_ref()?;
        Some((
            host.server_name.clone(),
            host.handle.endpoint_info(),
            host.handle.iroh_node().endpoint_addr(),
        ))
    }

    /// Gracefully stops the active server, if running.
    pub async fn stop(&self) {
        let active = {
            let mut guard = self.active.lock().await;
            guard.take()
        };
        if let Some(host) = active {
            host.handle.shutdown().await;
        }
    }

    /// Triggers an immediate self-ping probe on the active server.
    pub async fn trigger_ping_refresh(&self) {
        let guard = self.active.lock().await;
        if let Some(host) = guard.as_ref() {
            let _ = host.handle.trigger_ping_refresh();
        }
    }

    /// Returns a fresh telemetry snapshot when a server is active.
    pub async fn poll_snapshot(&self) -> Option<HostRuntimeSnapshot> {
        let guard = self.active.lock().await;
        let host = guard.as_ref()?;
        let _ = host.progress_rx.borrow();
        Some(capture_snapshot(&host.handle).await)
    }

    /// Kicks a connected player by UID and returns an updated snapshot.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if no server is active or the kick fails.
    pub async fn kick_player(&self, uid: i64) -> Result<HostRuntimeSnapshot, String> {
        let guard = self.active.lock().await;
        let host = guard
            .as_ref()
            .ok_or_else(|| "Server is not currently running.".to_owned())?;
        let _ = host
            .handle
            .kick_player(uid, None)
            .await
            .map_err(|err| err.user_summary())?;
        Ok(capture_snapshot(&host.handle).await)
    }

    /// Permanently bans a player by EA Account ID (without storing a reason).
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if no server is active or banning fails.
    pub async fn ban_player(
        &self,
        uid: i64,
        ea_account_id: Option<String>,
    ) -> Result<HostRuntimeSnapshot, String> {
        let guard = self.active.lock().await;
        let host = guard
            .as_ref()
            .ok_or_else(|| "Server is not currently running.".to_owned())?;
        let _ = host
            .handle
            .ban_player(uid, ea_account_id, None)
            .await
            .map_err(|err| err.user_summary())?;
        Ok(capture_snapshot(&host.handle).await)
    }

    /// Removes an EA Account ID from the encrypted banlist.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if no server is active or unbanning fails.
    pub async fn unban_account(&self, ea_account_id: &str) -> Result<HostRuntimeSnapshot, String> {
        let guard = self.active.lock().await;
        let host = guard
            .as_ref()
            .ok_or_else(|| "Server is not currently running.".to_owned())?;
        let _ = host
            .handle
            .unban_ea_account(ea_account_id)
            .await
            .map_err(|err| err.user_summary())?;
        Ok(capture_snapshot(&host.handle).await)
    }

    /// Clears the active server console ring buffer.
    pub async fn clear_console(&self) {
        let guard = self.active.lock().await;
        if let Some(host) = guard.as_ref() {
            host.handle.telemetry().clear_console();
        }
    }
}

async fn capture_snapshot(handle: &GameServerHandle) -> HostRuntimeSnapshot {
    let (players, bans) = {
        let lobby_arc = handle.lobby();
        let mgr = lobby_arc.lock().await;
        (mgr.snapshot().players, mgr.list_bans())
    };
    let telemetry = handle.telemetry_snapshot().await;
    let hub = handle.telemetry();
    let activity = hub.activity_history();
    let console_entries = hub.console_snapshot(&LogFilter::default());
    HostRuntimeSnapshot {
        telemetry,
        activity,
        bans,
        console_entries,
        players,
    }
}

/// Returns the process-wide [`HostRuntime`] shared by UI tasks and graceful shutdown.
#[must_use]
pub fn global_host_runtime() -> &'static HostRuntime {
    static RUNTIME: OnceLock<HostRuntime> = OnceLock::new();
    RUNTIME.get_or_init(HostRuntime::new)
}
