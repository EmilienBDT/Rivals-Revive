//! Pure Elm application state machine (`State`, `Message`, `ShellEffect`) for `rr-app`.
//!
//! Keeping all transitions pure and decoupled from the windowing backend enables fast
//! unit/integration testing without spawning a display server.

use iced::Theme;
use iced::window;
use rr_core::{
    APP_AUTHOR, APP_LICENSE, APP_NAME, APP_VERSION, AppConfig, AppPaths, CloseBehavior, FluentArg,
    I18n, ThemePreference,
};
use rr_system::{SystemTheme, UpdateCheckMode, UpdateCheckOutcome};

use crate::host::{HostEffect, HostMessage, HostState};
use crate::tray::{TrayCommand, TrayStatus};

/// Top-level navigation tabs in the Rivals Revive desktop shell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Tab {
    /// Host a local public or private server.
    Host,
    /// Browse/join servers, pick a session, and launch the game.
    #[default]
    Join,
    /// Profile, updates, theme, close behavior, and security metadata.
    Settings,
}

/// Dismissible one-time update notification banner displayed above tab content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateBanner {
    /// `SemVer` version string advertised by the new release.
    pub version: String,
    /// Release page URL opened by the user outside the app.
    pub release_url: String,
}

/// Side effects requested by [`AppState::apply_message`] and executed by the `iced` shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEffect {
    /// Hide the main window to the Windows system tray.
    HideWindowToTray,
    /// Restore, unminimize, and focus the main window.
    RestoreWindow,
    /// Tear down tray/background listeners and exit the process cleanly.
    ShutdownAndExit,
    /// Execute an asynchronous update check (manual or automatic).
    TriggerUpdateCheck(UpdateCheckMode),
    /// Update the system tray tooltip text.
    UpdateTrayTooltip(TrayStatus),
    /// Execute a Host tab side effect.
    Host(HostEffect),
}

/// Messages processed by the Elm `update` function.
#[derive(Debug, Clone)]
pub enum Message {
    /// Switch to the selected navigation tab.
    SelectTab(Tab),
    /// Change and persist the theme preference (`System` / `Light` / `Dark`).
    SetThemePreference(ThemePreference),
    /// Change and persist the close-button behavior (`MinimizeToTray` / `Exit`).
    SetCloseBehavior(CloseBehavior),
    /// OS theme changed live (`iced::system::theme_changes`).
    SystemThemeChanged(SystemTheme),
    /// Native main window finished opening.
    WindowOpened(window::Id),
    /// User clicked the native window close button (`X`) or pressed `Alt+F4`.
    WindowCloseRequested(window::Id),
    /// Command emitted by the Windows system tray icon or context menu.
    Tray(TrayCommand),
    /// A secondary launch attempted to start and requested focusing this window.
    ExternalWakeup,
    /// User clicked "Check for updates" in the Settings tab.
    CheckUpdatesManual,
    /// Asynchronous update check completed.
    UpdateCheckFinished(Result<UpdateCheckOutcome, String>),
    /// Dismiss the active one-time update banner.
    DismissUpdateBanner,
    /// Host tab action or async event.
    Host(HostMessage),
    /// One-second UI tick driving uptime, cooldowns, transient notices, and polling.
    Tick1s,
    /// No-op placeholder message.
    NoOp,
}

/// Root desktop application state shared by `update`, `view`, and `subscription`.
#[derive(Debug)]
pub struct AppState {
    /// Resolved application storage directories.
    pub paths: AppPaths,
    /// Persisted user configuration (`config.json`).
    pub config: AppConfig,
    /// Active Fluent localization catalog.
    pub i18n: I18n,
    /// Currently detected operating system theme.
    pub system_theme: SystemTheme,
    /// Active top-level navigation tab.
    pub active_tab: Tab,
    /// Native identifier of the main window once opened.
    pub main_window_id: Option<window::Id>,
    /// `true` when the main window is currently hidden in the system tray.
    pub window_hidden_to_tray: bool,
    /// Current status reflected in the system tray tooltip.
    pub tray_status: TrayStatus,
    /// Active one-time update notification banner, if any.
    pub update_banner: Option<UpdateBanner>,
    /// `true` while an update check HTTP request is in flight.
    pub checking_updates: bool,
    /// Human-readable status text shown in the Settings -> Updates section.
    pub update_status_text: Option<String>,
    /// Optional non-fatal status/error note when persisting configuration fails.
    pub last_shell_error: Option<String>,
    /// Host tab state machine.
    pub host: HostState,
}

impl AppState {
    /// Constructs an [`AppState`] from explicit components (used by boot and tests).
    #[must_use]
    pub fn from_parts(
        paths: AppPaths,
        config: AppConfig,
        i18n: I18n,
        system_theme: SystemTheme,
    ) -> Self {
        let host = HostState::from_config(&config);
        Self {
            paths,
            config,
            i18n,
            system_theme,
            active_tab: Tab::default(),
            main_window_id: None,
            window_hidden_to_tray: false,
            tray_status: TrayStatus::default(),
            update_banner: None,
            checking_updates: false,
            update_status_text: None,
            last_shell_error: None,
            host,
        }
    }

    /// Returns the localized native window title (`Rivals Revive v0.1.0`).
    #[must_use]
    pub fn window_title(&self) -> String {
        format!("{} v{APP_VERSION}", self.i18n.t("app-name"))
    }

    /// Resolves the effective `iced::Theme` from user preference and live OS theme.
    #[must_use]
    pub const fn resolved_theme(&self) -> Theme {
        match self.config.appearance.theme {
            ThemePreference::Light => Theme::Light,
            ThemePreference::Dark => Theme::Dark,
            ThemePreference::System => match self.system_theme {
                SystemTheme::Light => Theme::Light,
                SystemTheme::Dark => Theme::Dark,
            },
        }
    }

    /// Returns `true` when the 1-second timer subscription should run.
    #[must_use]
    pub const fn needs_second_tick(&self) -> bool {
        self.host.needs_second_tick()
    }

    /// Returns the static application metadata tuple `(name, version, author, license)`.
    #[must_use]
    pub const fn app_metadata() -> (&'static str, &'static str, &'static str, &'static str) {
        (APP_NAME, APP_VERSION, APP_AUTHOR, APP_LICENSE)
    }

    /// Applies one [`Message`] to `self` and returns any requested [`ShellEffect`]s.
    pub fn apply_message(&mut self, msg: Message) -> Vec<ShellEffect> {
        match msg {
            Message::SelectTab(tab) => {
                self.active_tab = tab;
                Vec::new()
            }
            Message::SetThemePreference(pref) => {
                self.config.appearance.theme = pref;
                self.persist_config();
                Vec::new()
            }
            Message::SetCloseBehavior(behavior) => {
                self.config.appearance.close_behavior = behavior;
                self.persist_config();
                Vec::new()
            }
            Message::SystemThemeChanged(theme) => {
                self.system_theme = theme;
                Vec::new()
            }
            Message::WindowOpened(id) => {
                self.main_window_id = Some(id);
                self.window_hidden_to_tray = false;
                Vec::new()
            }
            Message::WindowCloseRequested(id) => {
                self.main_window_id = Some(id);
                match self.config.appearance.close_behavior {
                    CloseBehavior::MinimizeToTray => {
                        self.window_hidden_to_tray = true;
                        vec![ShellEffect::HideWindowToTray]
                    }
                    CloseBehavior::Exit => vec![ShellEffect::ShutdownAndExit],
                }
            }
            Message::Tray(TrayCommand::OpenWindow) | Message::ExternalWakeup => {
                self.window_hidden_to_tray = false;
                vec![ShellEffect::RestoreWindow]
            }
            Message::Tray(TrayCommand::QuitApp) => vec![ShellEffect::ShutdownAndExit],
            Message::CheckUpdatesManual => {
                if self.checking_updates {
                    return Vec::new();
                }
                self.checking_updates = true;
                self.update_status_text = Some(self.i18n.t("settings-updates-checking"));
                vec![ShellEffect::TriggerUpdateCheck(UpdateCheckMode::Manual)]
            }
            Message::UpdateCheckFinished(result) => {
                self.handle_update_result(result);
                Vec::new()
            }
            Message::DismissUpdateBanner => {
                self.update_banner = None;
                Vec::new()
            }
            Message::Host(host_msg) => {
                let worker_url = self.config.worker.base_url.clone();
                let effects = self.host.apply(host_msg, &worker_url);
                self.process_host_effects(effects)
            }
            Message::Tick1s => {
                let effects = self.host.tick_1s();
                self.process_host_effects(effects)
            }
            Message::NoOp => Vec::new(),
        }
    }

    fn process_host_effects(&mut self, effects: Vec<HostEffect>) -> Vec<ShellEffect> {
        let mut out = Vec::new();
        for effect in effects {
            match effect {
                HostEffect::PersistHostConfig {
                    server_name,
                    visibility,
                    max_players,
                } => {
                    self.config.host.server_name = server_name;
                    self.config.host.visibility = visibility;
                    self.config.host.max_players = max_players;
                    self.persist_config();
                }
                HostEffect::SetTrayStatus(status) => {
                    self.tray_status = status;
                    out.push(ShellEffect::UpdateTrayTooltip(status));
                }
                other => out.push(ShellEffect::Host(other)),
            }
        }
        out
    }

    fn handle_update_result(&mut self, result: Result<UpdateCheckOutcome, String>) {
        self.checking_updates = false;
        match result {
            Ok(UpdateCheckOutcome::UpdateAvailable {
                release,
                should_notify_banner,
            }) => {
                let version = release.version.to_string();
                let message = self
                    .i18n
                    .t_args("settings-updates-available", &[("version", FluentArg::from(version.clone()))]);
                self.update_status_text = Some(message);
                if should_notify_banner {
                    self.update_banner = Some(UpdateBanner {
                        version,
                        release_url: release.release_url,
                    });
                }
                if let Ok(report) = AppConfig::load(&self.paths) {
                    self.config.updates.last_notified_version =
                        report.config.updates.last_notified_version;
                }
            }
            Ok(UpdateCheckOutcome::UpToDate { .. }) => {
                self.update_status_text = Some(self.i18n.t("settings-updates-up-to-date"));
            }
            Ok(UpdateCheckOutcome::AlreadyNotifiedSilenced { release }) => {
                self.update_status_text = Some(format!(
                    "{} ({})",
                    self.i18n.t("settings-updates-up-to-date"),
                    release.version
                ));
            }
            Ok(UpdateCheckOutcome::SkippedAutoDisabled) => {
                self.update_status_text = None;
            }
            Err(reason) => {
                self.update_status_text = Some(
                    self.i18n
                        .t_args("settings-updates-error", &[("reason", FluentArg::from(reason))]),
                );
            }
        }
    }

    fn persist_config(&mut self) {
        if let Err(err) = self.config.save(&self.paths) {
            tracing::warn!(error = %err, "failed to persist desktop configuration");
            self.last_shell_error = Some(err.to_string());
        } else {
            self.last_shell_error = None;
        }
    }
}
