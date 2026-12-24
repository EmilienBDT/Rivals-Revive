//! Pure Elm state machine and async client runtime for the Join tab.

use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Local};
use rr_api_types::{
    ServerEntry, ServerStatus, WireOnlinePlayer, WireSessionPreference, WireSessionSummary,
    validate_password, validate_server_name,
};
use rr_client::{
    ClientError, ClientIdentity, ConnectedHostSession, HostConnectConfig, PublicServerListing,
    WorkerClient, WorkerClientConfig,
};
use rr_core::{AppConfig, AppPaths};
use rr_network::{BatchPingConfig, IrohNode, IrohNodeConfig, ping_public_servers};
use rr_system::{
    GameLaunchOptions, InstallationDiscovery, MAX_FPS_CAP, MIN_FPS_CAP, execute_launch_plan,
    inspect_running_processes, plan_game_launch,
};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::tray::TrayStatus;

/// Maximum public servers displayed per page.
pub const SERVERS_PER_PAGE: usize = 5;
/// Default custom launch arguments pre-filled in Advanced Options.
pub const DEFAULT_CUSTOM_LAUNCH_ARGS: &str = "-RenderDevice.VSyncEnable 0 -noborder -windowed";
/// Automatic public directory refresh cadence (`60s` / `1 minute`).
pub const PUBLIC_AUTO_REFRESH_SECS: u64 = 60;
/// Silent automatic refresh cadence for the joined server's players and sessions (`5s`).
pub const CONNECTED_AUTO_REFRESH_SECS: u64 = 5;
/// Timeout applied when probing public servers over DERP relays.
pub const PUBLIC_PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Cooldown enforced on every Refresh button to prevent spam.
pub const REFRESH_COOLDOWN_SECS: u8 = 5;
/// Duration the checkmark remains visible on copy buttons.
pub const COPY_FEEDBACK_SECS: u8 = 2;

/// User choice inside the in-app Session Browser before launching Need for Speed Rivals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SessionSelection {
    /// Join the first available public session (or create one if none are joinable).
    #[default]
    Auto,
    /// Join a specific active session by `GID`.
    Existing(i64),
    /// Always create a new public `AllDrive` session.
    NewPublic,
    /// Always create a new private `AllDrive` session.
    NewPrivate,
}

impl SessionSelection {
    /// Converts this UI selection to its wire [`WireSessionPreference`].
    #[must_use]
    pub const fn to_wire(self) -> WireSessionPreference {
        match self {
            Self::Auto => WireSessionPreference::Auto,
            Self::Existing(gid) => WireSessionPreference::JoinSession { gid },
            Self::NewPublic => WireSessionPreference::CreateNewPublic,
            Self::NewPrivate => WireSessionPreference::CreateNewPrivate,
        }
    }
}

/// Connection failure categories displayed cleanly in the Join tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinConnectFailure {
    /// Player EA Account ID is banned on the target server.
    Blocked {
        /// Matched EA Account ID.
        ea_account_id: String,
    },
    /// Supplied private server password was rejected.
    InvalidPassword,
    /// Target server reached its finite player limit.
    ServerFull {
        /// Current online count.
        current: u16,
        /// Configured cap.
        max: u16,
    },
    /// Any other connection or validation failure.
    Error(String),
}

/// Refreshed lobby state returned by the connected host over `ControlRpc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedLobbyRefresh {
    /// Current online players across the server.
    pub online_players: u16,
    /// Configured total server player limit (`0` = unlimited).
    pub max_players: u16,
    /// All currently connected players (lobby and in-game).
    pub players: Vec<WireOnlinePlayer>,
    /// Public sessions visible in the session browser.
    pub sessions: Vec<WireSessionSummary>,
}

/// UI-ready snapshot of an active authenticated host connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedServerSnapshot {
    /// Connected server display name.
    pub server_name: String,
    /// `true` when connected to the server hosted locally by this same app instance.
    pub is_local_host: bool,
    /// Local client's assigned `iroh` mesh peer slot.
    pub local_peer_slot: u16,
    /// Current online players across the server.
    pub online_players: u16,
    /// Configured total server player limit (`0` = unlimited).
    pub max_players: u16,
    /// All currently connected players (lobby and in-game).
    pub players: Vec<WireOnlinePlayer>,
    /// Public sessions visible in the session browser.
    pub sessions: Vec<WireSessionSummary>,
    /// Whether the local `hosts` redirect is active.
    pub hosts_redirect_active: bool,
    /// Optional warning if `hosts` redirect could not be updated automatically.
    pub hosts_warning: Option<String>,
}

/// Live connection state displayed in the Join tab.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum JoinConnectionStatus {
    /// Not connected to any server.
    #[default]
    Disconnected,
    /// Handshake or directory resolution is in flight.
    Connecting(String),
    /// Connected and authenticated to the server.
    Connected(ConnectedServerSnapshot),
    /// Blocked / banned from the server.
    Blocked(String),
    /// Connection error message.
    Error(String),
}

/// Messages handled by [`JoinState::apply`].
#[derive(Debug, Clone)]
pub enum JoinMessage {
    /// User pressed Refresh on the Public Servers list.
    RefreshPublicClicked,
    /// Public directory fetch completed.
    PublicDirectoryLoaded(Result<Vec<PublicServerListing>, String>),
    /// Search bar text changed.
    SearchChanged(String),
    /// User clicked a pagination button (`<`, `1`, `2`, last, `>`).
    SelectPage(usize),
    /// Custom page number input changed (digits only).
    CustomPageInputChanged(String),
    /// Custom page input submitted.
    CommitCustomPage,
    /// User clicked Join on a public server entry.
    JoinPublicClicked(String),
    /// Private server name input changed.
    PrivateNameChanged(String),
    /// Private server password input changed.
    PrivatePasswordChanged(String),
    /// Toggle plaintext visibility on the private server password.
    ToggleShowPrivatePassword,
    /// Copy private server password to clipboard.
    CopyPrivatePassword,
    /// User clicked Join Private.
    JoinPrivateClicked,
    /// User clicked to rejoin their own locally hosted server.
    JoinLocalHostClicked,
    /// Connection attempt completed.
    ConnectionFinished(Result<ConnectedServerSnapshot, JoinConnectFailure>),
    /// User clicked Disconnect.
    DisconnectClicked,
    /// Clean disconnect completed.
    Disconnected,
    /// User clicked Refresh on the Session Browser.
    RefreshSessionsClicked,
    /// Session browser and player list refresh finished.
    SessionsRefreshed(Result<ConnectedLobbyRefresh, String>),
    /// User selected a session preference (`Auto`, existing `GID`, new public/private).
    SelectSession(SessionSelection),
    /// Optional new session name changed.
    NewSessionNameChanged(String),
    /// Optional new private session password changed.
    NewSessionPasswordChanged(String),
    /// Toggle plaintext visibility on the new session password.
    ToggleShowNewSessionPassword,
    /// Copy new session password to clipboard.
    CopyNewSessionPassword,
    /// Password entered to join a selected existing private session changed.
    JoinSessionPasswordChanged(String),
    /// Toggle plaintext visibility on the join-private-session password.
    ToggleShowJoinSessionPassword,
    /// Copy the join-private-session password to clipboard.
    CopyJoinSessionPassword,
    /// Toggle plaintext visibility of a private session's host-only password.
    ToggleShowHostSessionPassword(i64),
    /// Copy a private session's host-only password to clipboard.
    CopyHostSessionPassword(i64),
    /// Open inline password editor for a hosted private session.
    StartEditHostSessionPassword(i64),
    /// Inline replacement password text changed.
    EditHostSessionPasswordChanged(String),
    /// Toggle plaintext visibility on the inline replacement password field.
    ToggleShowEditHostSessionPassword,
    /// Cancel inline password editing.
    CancelEditHostSessionPassword,
    /// Submit replacement password to the server.
    SaveHostSessionPassword(i64),
    /// Server reply for updating a hosted private session's password.
    HostSessionPasswordUpdated(Result<i64, String>),
    /// Session preference RPC finished.
    PreferenceApplied(Result<(), String>),
    /// Toggle collapsible Advanced Options in Session Browser.
    ToggleAdvancedLaunch,
    /// FPS Cap input changed (digits only; preview updates on commit/blur).
    FpsCapChanged(String),
    /// Commit the FPS Cap value when focus leaves the input or Enter is pressed.
    CommitFpsCap,
    /// Custom arguments input changed.
    CustomArgsChanged(String),
    /// User clicked Launch Game.
    LaunchGameClicked,
    /// Game launch attempt finished.
    LaunchFinished(Result<String, String>),
}

/// Side effects emitted by [`JoinState::apply`] and executed by `lib.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinEffect {
    /// Fetch public servers (and probe ping latencies) from the Worker.
    FetchPublicDirectory {
        /// HTTPS Worker origin URL.
        worker_base_url: String,
    },
    /// Connect to a public server entry over `iroh`.
    ConnectPublic {
        /// Selected directory entry.
        entry: ServerEntry,
    },
    /// Resolve and connect to a private server over HTTPS + `iroh`.
    ConnectPrivate {
        /// HTTPS Worker origin URL.
        worker_base_url: String,
        /// Exact private server name.
        server_name: String,
        /// Plaintext password zeroized on drop.
        password: Zeroizing<String>,
    },
    /// Connect to the server hosted locally by this same application instance.
    ConnectLocalHost {
        /// Display name of the hosted server.
        server_name: String,
    },
    /// Disconnect from the active host and remove local `hosts` redirect.
    Disconnect,
    /// Query the connected host for active sessions.
    RefreshSessions,
    /// Send the one-shot session routing preference + optional name/password.
    ApplySessionPreference {
        /// Selected wire preference.
        preference: WireSessionPreference,
        /// Optional custom session name.
        session_name: Option<String>,
        /// Optional password for new/joined private session.
        session_password: Option<String>,
    },
    /// Send the session routing preference, await server validation, then launch the game.
    ApplyPreferenceAndLaunch {
        /// Selected wire preference.
        preference: WireSessionPreference,
        /// Optional custom session name.
        session_name: Option<String>,
        /// Password for creating or joining a private session (zeroized on drop).
        session_password: Option<Zeroizing<String>>,
        /// Game launch options.
        launch_options: GameLaunchOptions,
    },
    /// Request password rotation for a hosted private session.
    UpdateSessionPassword {
        /// Target private session identifier (`GID`).
        gid: i64,
        /// Replacement password (zeroized on drop).
        new_password: Zeroizing<String>,
    },
    /// Persist custom launch arguments in `config.json`.
    PersistLaunchArgs(String),
    /// Launch Need for Speed Rivals via EA App / Steam / direct exe.
    LaunchGame(GameLaunchOptions),
    /// Copy text to the system clipboard.
    CopyToClipboard(String),
    /// Update the system tray tooltip status.
    SetTrayStatus(TrayStatus),
}

/// Pure Elm state backing the Join tab.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct JoinState {
    /// Latest public servers fetched from the Worker.
    pub public_servers: Vec<PublicServerListing>,
    /// `true` while fetching public servers.
    pub loading_public: bool,
    /// Last public directory refresh timestamp (Unix seconds).
    pub last_public_refresh_unix: Option<i64>,
    /// Last public directory error, if any.
    pub public_error: Option<String>,
    /// Seconds remaining until the next automatic 60s directory refresh.
    pub public_auto_refresh_countdown_secs: u64,
    /// Remaining cooldown seconds on the Public Servers Refresh button.
    pub public_refresh_cooldown_secs: u8,
    /// Case-insensitive server name search query.
    pub search_query: String,
    /// Active 1-indexed page number.
    pub current_page: usize,
    /// Digits-only text backing the custom page jump input.
    pub custom_page_input: String,
    /// Private server name input (no placeholder).
    pub private_name: String,
    /// Private server password input (no placeholder).
    pub private_password: Zeroizing<String>,
    /// `true` when private password is shown in plaintext.
    pub show_private_password: bool,
    /// Remaining seconds showing `✓` on the private password copy button.
    pub copied_private_password_secs: u8,
    /// Active connection state.
    pub connection: JoinConnectionStatus,
    /// Remaining cooldown seconds on the Session Browser Refresh button.
    pub sessions_refresh_cooldown_secs: u8,
    /// Seconds remaining until the next silent connected lobby refresh.
    pub connected_auto_refresh_countdown_secs: u64,
    /// Selected session preference before launching the game.
    pub selected_session: SessionSelection,
    /// Optional name when creating a new public or private session.
    pub new_session_name: String,
    /// Mandatory password when creating a new private session.
    pub new_session_password: Zeroizing<String>,
    /// `true` when the new private session password is visible.
    pub show_new_session_password: bool,
    /// Remaining seconds showing `✓` on the new session password copy button.
    pub copied_new_session_password_secs: u8,
    /// Password entered to join an existing private session (non-host).
    pub join_session_password: Zeroizing<String>,
    /// `true` when the join-private-session password is visible.
    pub show_join_session_password: bool,
    /// Remaining seconds showing `✓` on the join-private-session password copy button.
    pub copied_join_session_password_secs: u8,
    /// Private session `GID`s whose host password is currently revealed in plaintext.
    pub show_host_session_password_gids: std::collections::BTreeSet<i64>,
    /// `(gid, seconds)` showing `✓` on a hosted private session's copy button.
    pub copied_host_session_password: Option<(i64, u8)>,
    /// Hosted private session `GID` currently open for inline password editing.
    pub editing_host_password_gid: Option<i64>,
    /// Replacement password draft while editing a hosted private session.
    pub edit_host_password_input: Zeroizing<String>,
    /// `true` when the inline replacement password input is visible.
    pub show_edit_host_password: bool,
    /// `true` while a password update RPC is in flight.
    pub updating_host_password: bool,
    /// Whether Advanced Options are expanded.
    pub show_advanced_launch: bool,
    /// Digits-only FPS Cap input text currently being edited.
    pub fps_cap_input: String,
    /// Committed FPS Cap shown in the `Adds: ...` preview (updated on blur/submit).
    pub committed_fps_cap: Option<u16>,
    /// `true` when `fps_cap_input` was edited and awaits blur/submit commit.
    pub fps_cap_dirty: bool,
    /// Optional validation note for out-of-range FPS Cap.
    pub fps_cap_error: Option<String>,
    /// Custom game launch arguments.
    pub custom_args: String,
    /// Transient feedback from the last launch attempt.
    pub launch_feedback: Option<String>,
}

impl JoinState {
    /// Builds initial Join state from persisted [`AppConfig`].
    #[must_use]
    pub fn from_config(config: &AppConfig) -> Self {
        let saved_args = config.launch.ea_advanced_args.trim();
        let custom_args = if saved_args.is_empty() {
            DEFAULT_CUSTOM_LAUNCH_ARGS.to_owned()
        } else {
            saved_args.to_owned()
        };
        Self {
            public_servers: Vec::new(),
            loading_public: false,
            last_public_refresh_unix: None,
            public_error: None,
            public_auto_refresh_countdown_secs: PUBLIC_AUTO_REFRESH_SECS,
            public_refresh_cooldown_secs: 0,
            search_query: String::new(),
            current_page: 1,
            custom_page_input: "1".to_owned(),
            private_name: String::new(),
            private_password: Zeroizing::new(String::new()),
            show_private_password: false,
            copied_private_password_secs: 0,
            connection: JoinConnectionStatus::Disconnected,
            sessions_refresh_cooldown_secs: 0,
            connected_auto_refresh_countdown_secs: CONNECTED_AUTO_REFRESH_SECS,
            selected_session: SessionSelection::Auto,
            new_session_name: String::new(),
            new_session_password: Zeroizing::new(String::new()),
            show_new_session_password: false,
            copied_new_session_password_secs: 0,
            join_session_password: Zeroizing::new(String::new()),
            show_join_session_password: false,
            copied_join_session_password_secs: 0,
            show_host_session_password_gids: std::collections::BTreeSet::new(),
            copied_host_session_password: None,
            editing_host_password_gid: None,
            edit_host_password_input: Zeroizing::new(String::new()),
            show_edit_host_password: false,
            updating_host_password: false,
            show_advanced_launch: false,
            fps_cap_input: String::new(),
            committed_fps_cap: None,
            fps_cap_dirty: false,
            fps_cap_error: None,
            custom_args,
            launch_feedback: None,
        }
    }

    /// Returns `true` when the 1-second timer subscription should stay active.
    #[must_use]
    pub const fn needs_second_tick(&self) -> bool {
        true
    }

    /// Returns `true` when connected to a host server.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self.connection, JoinConnectionStatus::Connected(_))
    }

    /// Filters by server name and sorts Official servers first, then alphabetically.
    #[must_use]
    pub fn filtered_and_sorted_servers(&self) -> Vec<&PublicServerListing> {
        let query = self.search_query.trim().to_lowercase();
        let mut items: Vec<&PublicServerListing> = self
            .public_servers
            .iter()
            .filter(|srv| query.is_empty() || srv.entry.name.to_lowercase().contains(&query))
            .collect();
        items.sort_by(|left, right| {
            right
                .entry
                .official
                .cmp(&left.entry.official)
                .then_with(|| {
                    left.entry
                        .name
                        .to_lowercase()
                        .cmp(&right.entry.name.to_lowercase())
                })
        });
        items
    }

    /// Returns the total number of pages for the current filtered server list (`>= 1`).
    #[must_use]
    pub fn total_pages(&self) -> usize {
        let count = self.filtered_and_sorted_servers().len();
        count.div_ceil(SERVERS_PER_PAGE).max(1)
    }

    /// Returns the servers visible on the active page (at most [`SERVERS_PER_PAGE`]).
    #[must_use]
    pub fn page_slice(&self) -> Vec<&PublicServerListing> {
        let sorted = self.filtered_and_sorted_servers();
        let total = sorted.len().div_ceil(SERVERS_PER_PAGE).max(1);
        let page = self.current_page.clamp(1, total);
        let start = (page - 1) * SERVERS_PER_PAGE;
        sorted.into_iter().skip(start).take(SERVERS_PER_PAGE).collect()
    }

    /// Formats the FPS Cap preview strictly from `committed_fps_cap` (updated on blur/submit).
    #[must_use]
    pub fn fps_preview_text(&self) -> String {
        self.committed_fps_cap.map_or_else(
            || "Leave empty to use default game cap".to_owned(),
            |fps| format!("Adds: -GameTime.MaxSimFps {fps} -GameTime.ForceSimRate {fps}+"),
        )
    }

    /// Advances cooldowns, copy indicators, and the 60-second public directory auto-refresh timer.
    pub fn tick_1s(&mut self, worker_base_url: &str) -> Vec<JoinEffect> {
        self.public_refresh_cooldown_secs = self.public_refresh_cooldown_secs.saturating_sub(1);
        self.sessions_refresh_cooldown_secs = self.sessions_refresh_cooldown_secs.saturating_sub(1);
        self.copied_private_password_secs = self.copied_private_password_secs.saturating_sub(1);
        self.copied_new_session_password_secs =
            self.copied_new_session_password_secs.saturating_sub(1);
        self.copied_join_session_password_secs =
            self.copied_join_session_password_secs.saturating_sub(1);
        if let Some((gid, secs)) = self.copied_host_session_password {
            self.copied_host_session_password = (secs > 1).then_some((gid, secs - 1));
        }

        let mut effects = Vec::new();
        if self.is_connected() {
            if self.connected_auto_refresh_countdown_secs <= 1 {
                self.connected_auto_refresh_countdown_secs = CONNECTED_AUTO_REFRESH_SECS;
                effects.push(JoinEffect::RefreshSessions);
            } else {
                self.connected_auto_refresh_countdown_secs =
                    self.connected_auto_refresh_countdown_secs.saturating_sub(1);
            }
        } else {
            self.connected_auto_refresh_countdown_secs = CONNECTED_AUTO_REFRESH_SECS;
        }

        if self.public_auto_refresh_countdown_secs <= 1 {
            self.public_auto_refresh_countdown_secs = PUBLIC_AUTO_REFRESH_SECS;
            if !self.loading_public {
                self.loading_public = true;
                effects.push(JoinEffect::FetchPublicDirectory {
                    worker_base_url: worker_base_url.to_owned(),
                });
            }
        } else {
            self.public_auto_refresh_countdown_secs =
                self.public_auto_refresh_countdown_secs.saturating_sub(1);
        }
        effects
    }

    /// Applies one [`JoinMessage`] and returns requested side effects.
    #[allow(clippy::too_many_lines)]
    pub fn apply(&mut self, msg: JoinMessage, worker_base_url: &str) -> Vec<JoinEffect> {
        match msg {
            JoinMessage::RefreshPublicClicked => self.handle_refresh_public(worker_base_url),
            JoinMessage::PublicDirectoryLoaded(res) => self.handle_public_loaded(res),
            JoinMessage::SearchChanged(query) => {
                self.search_query = query;
                self.current_page = 1;
                "1".clone_into(&mut self.custom_page_input);
                Vec::new()
            }
            JoinMessage::SelectPage(page) => {
                let total = self.total_pages();
                self.current_page = page.clamp(1, total);
                self.custom_page_input = self.current_page.to_string();
                Vec::new()
            }
            JoinMessage::CustomPageInputChanged(raw) => {
                self.custom_page_input = raw.chars().filter(char::is_ascii_digit).collect();
                Vec::new()
            }
            JoinMessage::CommitCustomPage => {
                if let Ok(parsed) = self.custom_page_input.parse::<usize>() {
                    let total = self.total_pages();
                    self.current_page = parsed.clamp(1, total);
                }
                self.custom_page_input = self.current_page.to_string();
                Vec::new()
            }
            JoinMessage::JoinPublicClicked(server_id) => self.handle_join_public(&server_id),
            JoinMessage::PrivateNameChanged(name) => {
                self.private_name = name;
                Vec::new()
            }
            JoinMessage::PrivatePasswordChanged(pwd) => {
                self.private_password = Zeroizing::new(pwd);
                Vec::new()
            }
            JoinMessage::ToggleShowPrivatePassword => {
                self.show_private_password = !self.show_private_password;
                Vec::new()
            }
            JoinMessage::CopyPrivatePassword => {
                if self.private_password.is_empty() {
                    Vec::new()
                } else {
                    self.copied_private_password_secs = COPY_FEEDBACK_SECS;
                    vec![JoinEffect::CopyToClipboard(
                        self.private_password.as_str().to_owned(),
                    )]
                }
            }
            JoinMessage::JoinPrivateClicked => self.handle_join_private(worker_base_url),
            JoinMessage::JoinLocalHostClicked => Vec::new(),
            JoinMessage::ConnectionFinished(res) => self.handle_connection_finished(res),
            JoinMessage::DisconnectClicked => vec![JoinEffect::Disconnect],
            JoinMessage::Disconnected => {
                self.connection = JoinConnectionStatus::Disconnected;
                self.selected_session = SessionSelection::Auto;
                self.sessions_refresh_cooldown_secs = 0;
                self.reset_session_password_ui_state();
                vec![JoinEffect::SetTrayStatus(TrayStatus::Idle)]
            }
            JoinMessage::RefreshSessionsClicked => self.handle_refresh_sessions(),
            JoinMessage::SessionsRefreshed(res) => self.handle_sessions_refreshed(res),
            JoinMessage::SelectSession(selection) => {
                self.launch_feedback = None;
                if matches!(selection, SessionSelection::Existing(gid) if self.selected_session != SessionSelection::Existing(gid))
                {
                    self.join_session_password = Zeroizing::new(String::new());
                    self.show_join_session_password = false;
                }
                self.selected_session = selection;
                match selection {
                    SessionSelection::NewPrivate => {
                        if validate_password(self.new_session_password.as_str()).is_ok() {
                            self.emit_preference_effect()
                        } else {
                            Vec::new()
                        }
                    }
                    SessionSelection::Existing(_) if self.selected_session_is_private_non_host() => {
                        Vec::new()
                    }
                    _ => self.emit_preference_effect(),
                }
            }
            JoinMessage::NewSessionNameChanged(name) => {
                self.new_session_name = name;
                Vec::new()
            }
            JoinMessage::NewSessionPasswordChanged(pwd) => {
                self.new_session_password = Zeroizing::new(pwd);
                Vec::new()
            }
            JoinMessage::ToggleShowNewSessionPassword => {
                self.show_new_session_password = !self.show_new_session_password;
                Vec::new()
            }
            JoinMessage::CopyNewSessionPassword => {
                if self.new_session_password.is_empty() {
                    Vec::new()
                } else {
                    self.copied_new_session_password_secs = COPY_FEEDBACK_SECS;
                    vec![JoinEffect::CopyToClipboard(
                        self.new_session_password.as_str().to_owned(),
                    )]
                }
            }
            JoinMessage::JoinSessionPasswordChanged(pwd) => {
                self.join_session_password = Zeroizing::new(pwd);
                Vec::new()
            }
            JoinMessage::ToggleShowJoinSessionPassword => {
                self.show_join_session_password = !self.show_join_session_password;
                Vec::new()
            }
            JoinMessage::CopyJoinSessionPassword => {
                if self.join_session_password.is_empty() {
                    Vec::new()
                } else {
                    self.copied_join_session_password_secs = COPY_FEEDBACK_SECS;
                    vec![JoinEffect::CopyToClipboard(
                        self.join_session_password.as_str().to_owned(),
                    )]
                }
            }
            JoinMessage::ToggleShowHostSessionPassword(gid) => {
                if !self.show_host_session_password_gids.remove(&gid) {
                    self.show_host_session_password_gids.insert(gid);
                }
                Vec::new()
            }
            JoinMessage::CopyHostSessionPassword(gid) => {
                let Some(pw) = self.host_password_for_session(gid).map(str::to_owned) else {
                    return Vec::new();
                };
                self.copied_host_session_password = Some((gid, COPY_FEEDBACK_SECS));
                vec![JoinEffect::CopyToClipboard(pw)]
            }
            JoinMessage::StartEditHostSessionPassword(gid) => {
                self.editing_host_password_gid = Some(gid);
                self.edit_host_password_input = Zeroizing::new(String::new());
                self.show_edit_host_password = false;
                self.launch_feedback = None;
                Vec::new()
            }
            JoinMessage::EditHostSessionPasswordChanged(pwd) => {
                self.edit_host_password_input = Zeroizing::new(pwd);
                Vec::new()
            }
            JoinMessage::ToggleShowEditHostSessionPassword => {
                self.show_edit_host_password = !self.show_edit_host_password;
                Vec::new()
            }
            JoinMessage::CancelEditHostSessionPassword => {
                self.editing_host_password_gid = None;
                self.edit_host_password_input = Zeroizing::new(String::new());
                self.show_edit_host_password = false;
                Vec::new()
            }
            JoinMessage::SaveHostSessionPassword(gid) => self.handle_save_host_password(gid),
            JoinMessage::HostSessionPasswordUpdated(res) => {
                self.updating_host_password = false;
                match res {
                    Ok(_gid) => {
                        self.editing_host_password_gid = None;
                        self.edit_host_password_input = Zeroizing::new(String::new());
                        self.show_edit_host_password = false;
                        self.launch_feedback = Some("Session password updated.".to_owned());
                        vec![JoinEffect::RefreshSessions]
                    }
                    Err(err) => {
                        self.launch_feedback = Some(err);
                        Vec::new()
                    }
                }
            }
            JoinMessage::PreferenceApplied(res) => {
                if let Err(err) = res {
                    self.launch_feedback = Some(err);
                }
                Vec::new()
            }
            JoinMessage::ToggleAdvancedLaunch => {
                self.show_advanced_launch = !self.show_advanced_launch;
                Vec::new()
            }
            JoinMessage::FpsCapChanged(raw) => {
                self.fps_cap_input = raw.chars().filter(char::is_ascii_digit).collect();
                self.fps_cap_dirty = true;
                Vec::new()
            }
            JoinMessage::CommitFpsCap => {
                self.commit_fps_cap();
                Vec::new()
            }
            JoinMessage::CustomArgsChanged(args) => {
                self.custom_args.clone_from(&args);
                vec![JoinEffect::PersistLaunchArgs(args)]
            }
            JoinMessage::LaunchGameClicked => self.handle_launch_clicked(),
            JoinMessage::LaunchFinished(res) => {
                self.launch_feedback = Some(match res {
                    Ok(msg) | Err(msg) => msg,
                });
                Vec::new()
            }
        }
    }

    fn handle_refresh_public(&mut self, worker_base_url: &str) -> Vec<JoinEffect> {
        if self.public_refresh_cooldown_secs > 0 || self.loading_public {
            return Vec::new();
        }
        self.loading_public = true;
        self.public_refresh_cooldown_secs = REFRESH_COOLDOWN_SECS;
        self.public_auto_refresh_countdown_secs = PUBLIC_AUTO_REFRESH_SECS;
        vec![JoinEffect::FetchPublicDirectory {
            worker_base_url: worker_base_url.to_owned(),
        }]
    }

    fn handle_public_loaded(
        &mut self,
        res: Result<Vec<PublicServerListing>, String>,
    ) -> Vec<JoinEffect> {
        self.loading_public = false;
        self.last_public_refresh_unix = Some(now_unix_secs());
        self.public_auto_refresh_countdown_secs = PUBLIC_AUTO_REFRESH_SECS;
        match res {
            Ok(servers) => {
                // Preserve cached ping/route when a refresh ran while connected and skipped
                // relay probing to avoid triggering DERP rate limits.
                let cached: std::collections::BTreeMap<_, _> = self
                    .public_servers
                    .iter()
                    .map(|s| (s.entry.id.clone(), (s.ping.clone(), s.route)))
                    .collect();
                self.public_servers = servers
                    .into_iter()
                    .map(|mut s| {
                        if s.ping.is_none()
                            && let Some((prev_ping, prev_route)) = cached.get(&s.entry.id)
                        {
                            s.ping.clone_from(prev_ping);
                            s.route = *prev_route;
                        }
                        s
                    })
                    .collect();
                self.public_error = None;
                let total = self.total_pages();
                self.current_page = self.current_page.clamp(1, total);
                self.custom_page_input = self.current_page.to_string();
            }
            Err(err) => {
                self.public_error = Some(err);
            }
        }
        Vec::new()
    }

    fn handle_join_public(&mut self, server_id: &str) -> Vec<JoinEffect> {
        let Some(listing) = self
            .public_servers
            .iter()
            .find(|s| s.entry.id == server_id)
        else {
            return Vec::new();
        };
        if listing.entry.status != ServerStatus::Online {
            return Vec::new();
        }
        self.connection = JoinConnectionStatus::Connecting(listing.entry.name.clone());
        self.launch_feedback = None;
        vec![JoinEffect::ConnectPublic {
            entry: listing.entry.clone(),
        }]
    }

    fn handle_join_private(&mut self, worker_base_url: &str) -> Vec<JoinEffect> {
        let trimmed_name = self.private_name.trim().to_owned();
        if let Err(err) = validate_server_name(&trimmed_name) {
            self.connection = JoinConnectionStatus::Error(format!("Invalid server name: {err}"));
            return Vec::new();
        }
        if let Err(err) = validate_password(self.private_password.as_str()) {
            self.connection = JoinConnectionStatus::Error(format!("Invalid password: {err}"));
            return Vec::new();
        }
        self.connection = JoinConnectionStatus::Connecting(trimmed_name.clone());
        self.launch_feedback = None;
        vec![JoinEffect::ConnectPrivate {
            worker_base_url: worker_base_url.to_owned(),
            server_name: trimmed_name,
            password: self.private_password.clone(),
        }]
    }

    fn handle_connection_finished(
        &mut self,
        res: Result<ConnectedServerSnapshot, JoinConnectFailure>,
    ) -> Vec<JoinEffect> {
        match res {
            Ok(snap) => {
                self.launch_feedback.clone_from(&snap.hosts_warning);
                self.connection = JoinConnectionStatus::Connected(snap);
                self.selected_session = SessionSelection::Auto;
                self.connected_auto_refresh_countdown_secs = CONNECTED_AUTO_REFRESH_SECS;
                self.reset_session_password_ui_state();
                vec![JoinEffect::SetTrayStatus(TrayStatus::Connected)]
            }
            Err(failure) => {
                self.connection = match failure {
                    JoinConnectFailure::Blocked { ea_account_id } => {
                        JoinConnectionStatus::Blocked(format!(
                            "Blocked: EA account {ea_account_id} is banned from this server."
                        ))
                    }
                    JoinConnectFailure::InvalidPassword => {
                        JoinConnectionStatus::Error("Incorrect server password.".to_owned())
                    }
                    JoinConnectFailure::ServerFull { current, max } => {
                        JoinConnectionStatus::Error(format!("Server is full ({current}/{max})."))
                    }
                    JoinConnectFailure::Error(msg) => JoinConnectionStatus::Error(msg),
                };
                vec![JoinEffect::SetTrayStatus(TrayStatus::Idle)]
            }
        }
    }

    fn handle_refresh_sessions(&mut self) -> Vec<JoinEffect> {
        if !self.is_connected() || self.sessions_refresh_cooldown_secs > 0 {
            return Vec::new();
        }
        self.sessions_refresh_cooldown_secs = REFRESH_COOLDOWN_SECS;
        self.connected_auto_refresh_countdown_secs = CONNECTED_AUTO_REFRESH_SECS;
        vec![JoinEffect::RefreshSessions]
    }

    fn handle_sessions_refreshed(
        &mut self,
        res: Result<ConnectedLobbyRefresh, String>,
    ) -> Vec<JoinEffect> {
        match res {
            Ok(refreshed) => {
                if let JoinConnectionStatus::Connected(snap) = &mut self.connection {
                    snap.online_players = refreshed.online_players;
                    snap.max_players = refreshed.max_players;
                    snap.players = refreshed.players;
                    snap.sessions = refreshed.sessions;
                }
            }
            Err(err) => {
                self.launch_feedback = Some(err);
            }
        }
        Vec::new()
    }

    fn emit_preference_effect(&self) -> Vec<JoinEffect> {
        if !self.is_connected() {
            return Vec::new();
        }
        let session_name = match self.selected_session {
            SessionSelection::NewPublic | SessionSelection::NewPrivate => {
                let trimmed = self.new_session_name.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            SessionSelection::Auto | SessionSelection::Existing(_) => None,
        };
        let session_password = match self.selected_session {
            SessionSelection::NewPrivate => {
                let trimmed = self.new_session_password.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            _ => None,
        };
        vec![JoinEffect::ApplySessionPreference {
            preference: self.selected_session.to_wire(),
            session_name,
            session_password,
        }]
    }

    fn commit_fps_cap(&mut self) {
        self.fps_cap_dirty = false;
        if self.fps_cap_input.is_empty() {
            self.committed_fps_cap = None;
            self.fps_cap_error = None;
            return;
        }
        match self.fps_cap_input.parse::<u16>() {
            Ok(fps) if (MIN_FPS_CAP..=MAX_FPS_CAP).contains(&fps) => {
                self.committed_fps_cap = Some(fps);
                self.fps_cap_error = None;
            }
            _ => {
                self.committed_fps_cap = None;
                self.fps_cap_error = Some(format!(
                    "FPS cap must be between {MIN_FPS_CAP} and {MAX_FPS_CAP}."
                ));
            }
        }
    }

    fn reset_session_password_ui_state(&mut self) {
        self.join_session_password = Zeroizing::new(String::new());
        self.show_join_session_password = false;
        self.copied_join_session_password_secs = 0;
        self.show_host_session_password_gids.clear();
        self.copied_host_session_password = None;
        self.editing_host_password_gid = None;
        self.edit_host_password_input = Zeroizing::new(String::new());
        self.show_edit_host_password = false;
        self.updating_host_password = false;
    }

    fn selected_session_entry(&self) -> Option<&WireSessionSummary> {
        let SessionSelection::Existing(gid) = self.selected_session else {
            return None;
        };
        let JoinConnectionStatus::Connected(snap) = &self.connection else {
            return None;
        };
        snap.sessions.iter().find(|s| s.gid == gid)
    }

    fn host_password_for_session(&self, gid: i64) -> Option<&str> {
        let JoinConnectionStatus::Connected(snap) = &self.connection else {
            return None;
        };
        snap.sessions
            .iter()
            .find(|s| s.gid == gid)
            .and_then(|s| s.host_password.as_deref())
    }

    fn selected_session_is_private_non_host(&self) -> bool {
        self.selected_session_entry()
            .is_some_and(|s| !s.is_public && s.host_password.is_none())
    }

    fn handle_save_host_password(&mut self, gid: i64) -> Vec<JoinEffect> {
        if self.updating_host_password {
            return Vec::new();
        }
        if self.edit_host_password_input.trim().is_empty() {
            self.launch_feedback = Some("Please enter a password.".to_owned());
            return Vec::new();
        }
        if let Err(err) = validate_password(self.edit_host_password_input.as_str()) {
            self.launch_feedback = Some(format!("Invalid session password: {err}"));
            return Vec::new();
        }
        self.updating_host_password = true;
        self.launch_feedback = None;
        vec![JoinEffect::UpdateSessionPassword {
            gid,
            new_password: self.edit_host_password_input.clone(),
        }]
    }

    fn handle_launch_clicked(&mut self) -> Vec<JoinEffect> {
        if !self.is_connected() {
            self.launch_feedback = Some("Connect to a server before launching the game.".to_owned());
            return Vec::new();
        }
        if self.fps_cap_dirty {
            self.commit_fps_cap();
        }
        if let Some(err) = self.fps_cap_error.clone() {
            self.launch_feedback = Some(err);
            return Vec::new();
        }

        let session_password = match self.selected_session {
            SessionSelection::NewPrivate => {
                if self.new_session_password.trim().is_empty() {
                    self.launch_feedback =
                        Some("Please enter a password to create a private session.".to_owned());
                    return Vec::new();
                }
                if let Err(err) = validate_password(self.new_session_password.as_str()) {
                    self.launch_feedback = Some(format!("Invalid session password: {err}"));
                    return Vec::new();
                }
                Some(self.new_session_password.clone())
            }
            SessionSelection::Existing(gid) => {
                if let Some(host_pw) = self.host_password_for_session(gid) {
                    Some(Zeroizing::new(host_pw.to_owned()))
                } else if self.selected_session_is_private_non_host() {
                    if self.join_session_password.trim().is_empty() {
                        self.launch_feedback =
                            Some("Please enter the session password.".to_owned());
                        return Vec::new();
                    }
                    if let Err(err) = validate_password(self.join_session_password.as_str()) {
                        self.launch_feedback = Some(format!("Invalid session password: {err}"));
                        return Vec::new();
                    }
                    Some(self.join_session_password.clone())
                } else {
                    None
                }
            }
            SessionSelection::Auto | SessionSelection::NewPublic => None,
        };

        let session_name = match self.selected_session {
            SessionSelection::NewPublic | SessionSelection::NewPrivate => {
                let trimmed = self.new_session_name.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            SessionSelection::Auto | SessionSelection::Existing(_) => None,
        };

        self.launch_feedback = None;
        vec![JoinEffect::ApplyPreferenceAndLaunch {
            preference: self.selected_session.to_wire(),
            session_name,
            session_password,
            launch_options: GameLaunchOptions {
                offer_id: None,
                fps_cap: self.committed_fps_cap,
                custom_args: self.custom_args.clone(),
                allow_steam_fallback: true,
                prefer_direct_exe: false,
            },
        }]
    }
}

/// Formats a Unix timestamp as local `HH:MM` (`AM/PM` for English, `24h` otherwise, no seconds).
#[must_use]
pub fn format_local_time_hm(unix_secs: i64, locale: &str) -> String {
    let Some(utc) = DateTime::from_timestamp(unix_secs, 0) else {
        return "--:--".to_owned();
    };
    let local = utc.with_timezone(&Local);
    if locale.to_ascii_lowercase().starts_with("en") {
        local.format("%I:%M %p").to_string()
    } else {
        local.format("%H:%M").to_string()
    }
}

/// Formats a Unix timestamp as local date + `HH:MM` without seconds.
#[must_use]
pub fn format_local_datetime_hm(unix_secs: i64, locale: &str) -> String {
    let Some(utc) = DateTime::from_timestamp(unix_secs, 0) else {
        return "--".to_owned();
    };
    let local = utc.with_timezone(&Local);
    if locale.to_ascii_lowercase().starts_with("en") {
        local.format("%m/%d/%Y %I:%M %p").to_string()
    } else {
        local.format("%d/%m/%Y %H:%M").to_string()
    }
}

struct ActiveJoinSession {
    session: ConnectedHostSession,
    node: IrohNode,
    paths: AppPaths,
    hosts_redirect_owned: bool,
}

/// Async owner managing the active client connection over `iroh` and `hosts` redirect.
#[derive(Default)]
pub struct JoinRuntime {
    active: Arc<Mutex<Option<ActiveJoinSession>>>,
    probe_node: Arc<Mutex<Option<Arc<IrohNode>>>>,
}

impl fmt::Debug for JoinRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinRuntime").finish_non_exhaustive()
    }
}

impl JoinRuntime {
    /// Creates an empty client runtime controller.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queries the Cloudflare Worker public server directory and probes latencies in parallel.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if the directory request fails.
    pub async fn fetch_public_directory(
        &self,
        worker_base_url: String,
    ) -> Result<Vec<PublicServerListing>, String> {
        let worker = WorkerClient::new(&WorkerClientConfig::https(worker_base_url))
            .map_err(|err| err.user_summary())?;
        let resp = worker
            .list_public_servers()
            .await
            .map_err(|err| err.user_summary())?;

        // Avoid opening extra DERP connections while already connected so public relays do not
        // rate-limit or throttle the active gameplay tunnel.
        if self.active.lock().await.is_some() {
            return Ok(resp
                .servers
                .into_iter()
                .map(|entry| PublicServerListing {
                    entry,
                    ping: None,
                    route: rr_network::RouteKind::Unknown,
                })
                .collect());
        }

        let probe_node = {
            let mut guard = self.probe_node.lock().await;
            if let Some(existing) = guard.as_ref() {
                Some(Arc::clone(existing))
            } else if let Ok(node) = IrohNode::bind(IrohNodeConfig::default()).await {
                let _ = node.wait_online().await;
                let shared = Arc::new(node);
                *guard = Some(Arc::clone(&shared));
                Some(shared)
            } else {
                None
            }
        };

        if let Some(probe_node) = probe_node {
            let ping_cfg = BatchPingConfig {
                timeout: PUBLIC_PING_TIMEOUT,
                ..BatchPingConfig::default()
            };
            let results = ping_public_servers(&probe_node, &resp.servers, ping_cfg).await;
            let listings = resp
                .servers
                .into_iter()
                .zip(results)
                .map(|(entry, sample)| PublicServerListing {
                    entry,
                    ping: Some(sample.status),
                    route: sample.route,
                })
                .collect();
            return Ok(listings);
        }

        Ok(resp
            .servers
            .into_iter()
            .map(|entry| PublicServerListing {
                entry,
                ping: None,
                route: rr_network::RouteKind::Unknown,
            })
            .collect())
    }

    /// Connects to a public server entry over `iroh`.
    ///
    /// # Errors
    ///
    /// Returns a classified [`JoinConnectFailure`].
    pub async fn connect_public(
        &self,
        entry: ServerEntry,
        identity: ClientIdentity,
        paths: AppPaths,
    ) -> Result<ConnectedServerSnapshot, JoinConnectFailure> {
        self.disconnect().await;
        let node = IrohNode::bind(IrohNodeConfig::default())
            .await
            .map_err(|err| JoinConnectFailure::Error(err.to_string()))?;
        if let Err(err) = node.wait_online().await {
            tracing::warn!(error = %err, "iroh endpoint did not finish relay registration before public connect");
        }
        let session = match ConnectedHostSession::connect_public(
            &node,
            &entry,
            &identity,
            HostConnectConfig::default(),
            None,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                node.close().await;
                return Err(map_client_error(err));
            }
        };
        self.finalize_connection(session, node, &paths, false).await
    }

    /// Connects directly to the server hosted locally by this same application instance.
    ///
    /// # Errors
    ///
    /// Returns a classified [`JoinConnectFailure`].
    pub async fn connect_local_host(
        &self,
        server_name: String,
        endpoint_info: rr_api_types::IrohEndpointInfo,
        endpoint_addr: rr_network::EndpointAddr,
        identity: ClientIdentity,
        paths: AppPaths,
    ) -> Result<ConnectedServerSnapshot, JoinConnectFailure> {
        self.disconnect().await;
        let node = IrohNode::bind(IrohNodeConfig::default())
            .await
            .map_err(|err| JoinConnectFailure::Error(err.to_string()))?;
        if let Err(err) = node.wait_online().await {
            tracing::warn!(error = %err, "iroh endpoint did not finish relay registration before local host connect");
        }
        let session = match ConnectedHostSession::connect_to_addr(
            &node,
            server_name,
            endpoint_info,
            endpoint_addr,
            &identity,
            HostConnectConfig::default(),
            None,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                node.close().await;
                return Err(map_client_error(err));
            }
        };
        self.finalize_connection(session, node, &paths, true).await
    }

    /// Resolves and connects to a password-protected private server over HTTPS + `iroh`.
    ///
    /// # Errors
    ///
    /// Returns a classified [`JoinConnectFailure`].
    pub async fn connect_private(
        &self,
        worker_base_url: String,
        server_name: String,
        password: Zeroizing<String>,
        identity: ClientIdentity,
        paths: AppPaths,
    ) -> Result<ConnectedServerSnapshot, JoinConnectFailure> {
        self.disconnect().await;
        let worker = WorkerClient::new(&WorkerClientConfig::https(worker_base_url))
            .map_err(map_client_error)?;
        let node = IrohNode::bind(IrohNodeConfig::default())
            .await
            .map_err(|err| JoinConnectFailure::Error(err.to_string()))?;
        if let Err(err) = node.wait_online().await {
            tracing::warn!(error = %err, "iroh endpoint did not finish relay registration before private connect");
        }
        let session = match ConnectedHostSession::connect_private(
            &worker,
            &node,
            &server_name,
            password.as_str(),
            &identity,
            HostConnectConfig::default(),
            None,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                node.close().await;
                return Err(map_client_error(err));
            }
        };
        self.finalize_connection(session, node, &paths, false).await
    }

    async fn finalize_connection(
        &self,
        session: ConnectedHostSession,
        node: IrohNode,
        paths: &AppPaths,
        is_local_host: bool,
    ) -> Result<ConnectedServerSnapshot, JoinConnectFailure> {
        let (hosts_redirect_active, hosts_warning) = apply_hosts_redirect(paths);
        let state = session.state();
        let snap = match state {
            rr_client::ClientConnectionState::Connected {
                server_name,
                peer_slot,
                online_players,
                max_players,
                players,
                sessions,
                ..
            } => ConnectedServerSnapshot {
                server_name,
                is_local_host,
                local_peer_slot: peer_slot,
                online_players,
                max_players,
                players,
                sessions,
                hosts_redirect_active,
                hosts_warning,
            },
            _ => ConnectedServerSnapshot {
                server_name: session.server_name().to_owned(),
                is_local_host,
                local_peer_slot: 0,
                online_players: 0,
                max_players: 0,
                players: Vec::new(),
                sessions: Vec::new(),
                hosts_redirect_active,
                hosts_warning,
            },
        };

        let active = ActiveJoinSession {
            session,
            node,
            paths: paths.clone(),
            hosts_redirect_owned: hosts_redirect_active,
        };

        let mut guard = self.active.lock().await;
        *guard = Some(active);
        Ok(snap)
    }

    /// Queries the connected host for live counts, connected players, and public sessions.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if not connected or RPC fails.
    pub async fn refresh_sessions(&self) -> Result<ConnectedLobbyRefresh, String> {
        let guard = self.active.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "Not connected to any server.".to_owned())?;
        let (online_players, max_players, players, sessions) = active
            .session
            .refresh_lobby_snapshot()
            .await
            .map_err(|err| err.user_summary())?;
        Ok(ConnectedLobbyRefresh {
            online_players,
            max_players,
            players,
            sessions,
        })
    }

    /// Sends the one-shot session routing preference and optional session name/password.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if not connected or RPC fails.
    pub async fn apply_session_preference(
        &self,
        preference: WireSessionPreference,
        session_name: Option<String>,
        session_password: Option<String>,
    ) -> Result<(), String> {
        let guard = self.active.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "Not connected to any server.".to_owned())?;
        let _ = active
            .session
            .set_join_preference_with_options(preference, session_name, session_password)
            .await
            .map_err(|err| err.user_summary())?;
        Ok(())
    }

    /// Sends the one-shot session routing preference, waits for server validation, and only
    /// launches Need for Speed Rivals if the server accepts the preference/password.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if validation, RPC, or launching fails.
    pub async fn apply_preference_and_launch(
        &self,
        preference: WireSessionPreference,
        session_name: Option<String>,
        session_password: Option<Zeroizing<String>>,
        options: GameLaunchOptions,
    ) -> Result<String, String> {
        let pwd = session_password.map(|p| p.as_str().to_owned());
        self.apply_session_preference(preference, session_name, pwd)
            .await?;
        self.launch_game(options).await
    }

    /// Updates the password for hosted private session `gid`.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if not connected or the server rejects the update.
    pub async fn update_session_password(
        &self,
        gid: i64,
        new_password: Zeroizing<String>,
    ) -> Result<i64, String> {
        let guard = self.active.lock().await;
        let active = guard
            .as_ref()
            .ok_or_else(|| "Not connected to any server.".to_owned())?;
        active
            .session
            .update_session_password(gid, new_password.as_str().to_owned())
            .await
            .map_err(|err| err.user_summary())?;
        Ok(gid)
    }

    /// Propagates a live avatar addition, replacement, or deletion to the connected host.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if RPC fails.
    pub async fn update_avatar(&self, avatar_jpeg: Option<Vec<u8>>) -> Result<(), String> {
        let guard = self.active.lock().await;
        let Some(active) = guard.as_ref() else {
            return Ok(());
        };
        let _ = active
            .session
            .update_avatar(avatar_jpeg.as_deref())
            .await
            .map_err(|err| err.user_summary())?;
        Ok(())
    }

    /// Checks launch preconditions and launches Need for Speed Rivals via EA App.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if preconditions or launching fail.
    pub async fn launch_game(&self, options: GameLaunchOptions) -> Result<String, String> {
        let server_connected = self.active.lock().await.is_some();
        tokio::task::spawn_blocking(move || {
            let discovery = InstallationDiscovery::discover();
            let procs = inspect_running_processes().unwrap_or_default();
            let hosts_redirect_active = is_hosts_redirect_active();
            let preflight = rr_system::LaunchPreflight {
                server_connected,
                hosts_redirect_active,
                ea_app_running: procs.ea_app_running,
                game_already_running: procs.game_running,
            };
            let plan = plan_game_launch(
                &preflight,
                &options,
                discovery.game_exe.as_deref(),
                discovery.ea_app_exe.is_some() || procs.ea_app_running,
            )
            .map_err(|err| err.to_string())?;
            execute_launch_plan(&plan).map_err(|err| err.to_string())?;
            Ok("Need for Speed Rivals launch triggered.".to_owned())
        })
        .await
        .unwrap_or_else(|err| Err(format!("launch task failed: {err}")))
    }

    /// Cleanly disconnects from the host and drops any `hosts` redirect guard.
    pub async fn disconnect(&self) {
        let active = {
            let mut guard = self.active.lock().await;
            guard.take()
        };
        if let Some(a) = active {
            a.session.disconnect().await;
            a.node.close().await;
            if a.hosts_redirect_owned {
                remove_hosts_redirect(&a.paths);
            }
        }
    }
}

fn map_client_error(err: ClientError) -> JoinConnectFailure {
    match err {
        ClientError::Banned { ea_account_id, .. } => {
            JoinConnectFailure::Blocked { ea_account_id }
        }
        ClientError::InvalidPassword => JoinConnectFailure::InvalidPassword,
        ClientError::ServerFull { current, max } => JoinConnectFailure::ServerFull { current, max },
        other => JoinConnectFailure::Error(other.user_summary()),
    }
}

fn apply_hosts_redirect(paths: &AppPaths) -> (bool, Option<String>) {
    #[cfg(windows)]
    {
        let manager = rr_system::HostsManager::system_default(paths);
        match manager.enable_local_redirect() {
            Ok(_) => (true, None),
            Err(err) => (
                false,
                Some(format!(
                    "Could not update Windows hosts file automatically: {err}. Run as administrator to redirect traffic."
                )),
            ),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        (false, None)
    }
}

fn remove_hosts_redirect(paths: &AppPaths) {
    #[cfg(windows)]
    {
        let manager = rr_system::HostsManager::system_default(paths);
        let _ = manager.disable_redirect();
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
    }
}

fn is_hosts_redirect_active() -> bool {
    #[cfg(windows)]
    {
        let manager = rr_system::HostsManager::system_default(&AppPaths::from_root("."));
        manager
            .inspect(std::net::Ipv4Addr::LOCALHOST)
            .is_ok_and(|status| status.active && status.foreign_conflicts.is_empty())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn now_unix_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// Returns the process-wide [`JoinRuntime`] shared by UI tasks and graceful shutdown.
#[must_use]
pub fn global_join_runtime() -> &'static JoinRuntime {
    static RUNTIME: OnceLock<JoinRuntime> = OnceLock::new();
    RUNTIME.get_or_init(JoinRuntime::new)
}
