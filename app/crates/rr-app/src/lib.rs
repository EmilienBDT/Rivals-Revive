//! Native Windows 10/11 desktop shell for Rivals Revive (`iced`).

#![deny(unsafe_code)]

pub mod events;
pub mod host;
pub mod icons;
pub mod join;
pub mod selectable_text;
pub mod settings;
pub mod state;
pub mod tray;
pub mod view;
pub mod view_host;
pub mod view_join;
pub mod view_settings;

use std::time::Duration;

use iced::{Size, Subscription, Task, window};
use rr_client::ClientIdentity;
use rr_core::{APP_VERSION, AppConfig, AppPaths, I18n, LocalAvatarManager};
use rr_system::{
    InstallationDiscovery, SemVer, SystemTheme, UpdateCheckMode, UpdaterClient, UpdaterConfig,
    detect_system_theme, resolve_ea_identity, scan_installed_dlcs,
};

use crate::events::ShellEvent;
use crate::host::{HostEffect, HostMessage, global_host_runtime};
use crate::join::{JoinEffect, JoinMessage, global_join_runtime};
use crate::settings::{SettingsEffect, SettingsMessage};
use crate::state::{AppState, Message, ShellEffect};
use crate::tray::{SystemTray, TrayStatus};

/// Default logical width of the main window.
pub const DEFAULT_WINDOW_WIDTH: f32 = 960.0;
/// Default logical height of the main window.
pub const DEFAULT_WINDOW_HEIGHT: f32 = 680.0;
/// Minimum logical width of the main window.
pub const MIN_WINDOW_WIDTH: f32 = 720.0;
/// Minimum logical height of the main window.
pub const MIN_WINDOW_HEIGHT: f32 = 520.0;

/// Launches the `iced` desktop application loop.
///
/// # Errors
///
/// Returns [`iced::Error`] if window creation or rendering fails.
pub fn run_desktop_app() -> iced::Result {
    let window_settings = window::Settings {
        size: Size::new(DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT),
        min_size: Some(Size::new(MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)),
        resizable: true,
        decorations: true,
        exit_on_close_request: false,
        position: window::Position::Centered,
        icon: icons::load_window_icon(),
        ..window::Settings::default()
    };

    iced::application(boot, update, view::view)
        .title(AppState::window_title)
        .theme(AppState::resolved_theme)
        .subscription(subscription)
        .window(window_settings)
        .run()
}

fn boot() -> (AppState, Task<Message>) {
    let paths = AppPaths::resolve().unwrap_or_else(|_| AppPaths::from_root("."));
    let _ = paths.ensure_dirs();
    let config = AppConfig::load(&paths).map_or_else(|_| AppConfig::default(), |r| r.config);
    let i18n = I18n::new(config.appearance.locale.as_deref())
        .or_else(|_| I18n::from_selection(None, None))
        .unwrap_or_else(|err| {
            eprintln!("failed to initialize embedded localization catalog: {err}");
            std::process::exit(1);
        });
    let system_theme = detect_system_theme();

    let tray_tx = events::tray_command_sender();
    match SystemTray::create(&i18n, tray_tx) {
        Ok(tray) => tray::install_local_tray(tray),
        Err(err) => tracing::warn!(error = %err, "failed to initialize Windows system tray"),
    }

    let auto_check_enabled = config.updates.auto_check;
    let worker_url = config.worker.base_url.clone();
    let mut state = AppState::from_parts(paths.clone(), config.clone(), i18n, system_theme);

    let discovery = InstallationDiscovery::discover();
    let career_override = config
        .launch
        .career_save_override
        .and_then(|v| i64::try_from(v).ok());
    let ea_id = resolve_ea_identity(
        &discovery.ea_desktop_data_dir,
        &discovery.ea_logs_dir,
        &discovery.saves_dir,
        career_override,
    );
    state.settings.apply_ea_identity(
        ea_id.ea_default_nickname,
        ea_id.ea_account_id,
        ea_id.career_save_id,
    );

    let mut initial_tasks = vec![Task::perform(
        async move { global_join_runtime().fetch_public_directory(worker_url).await },
        |res| Message::Join(JoinMessage::PublicDirectoryLoaded(res)),
    )];
    if auto_check_enabled {
        initial_tasks.push(spawn_update_check(paths, config, UpdateCheckMode::Automatic));
    }
    (state, Task::batch(initial_tasks))
}

fn update(state: &mut AppState, message: Message) -> Task<Message> {
    if matches!(message, Message::PointerOrTabBlurCheck) {
        return iced::widget::operation::is_focused(iced::widget::Id::new(
            view_join::FPS_CAP_INPUT_ID,
        ))
        .map(Message::FpsCapFocusChecked);
    }

    let effects = state.apply_message(message);
    let mut tasks = Vec::new();

    for effect in effects {
        match effect {
            ShellEffect::HideWindowToTray => {
                if let Some(id) = state.main_window_id {
                    tasks.push(window::set_mode(id, window::Mode::Hidden));
                }
            }
            ShellEffect::RestoreWindow => {
                if let Some(id) = state.main_window_id {
                    tasks.push(Task::batch([
                        window::set_mode(id, window::Mode::Windowed),
                        window::minimize(id, false),
                        window::gain_focus(id),
                    ]));
                }
            }
            ShellEffect::ShutdownAndExit => {
                events::signal_shutdown();
                tray::clear_local_tray();
                tasks.push(
                    Task::perform(
                        async {
                            global_join_runtime().disconnect().await;
                            global_host_runtime().stop().await;
                        },
                        |()| Message::NoOp,
                    )
                    .chain(iced::exit()),
                );
            }
            ShellEffect::TriggerUpdateCheck(mode) => {
                tasks.push(spawn_update_check(
                    state.paths.clone(),
                    state.config.clone(),
                    mode,
                ));
            }
            ShellEffect::UpdateTrayTooltip(status) => {
                update_tray_tooltip(status, &state.i18n);
            }
            ShellEffect::Host(effect) => {
                tasks.push(run_host_effect(state, effect));
            }
            ShellEffect::Join(effect) => {
                tasks.push(run_join_effect(state, effect));
            }
            ShellEffect::Settings(effect) => {
                tasks.push(run_settings_effect(state, effect));
            }
        }
    }

    Task::batch(tasks)
}

fn build_client_identity(state: &AppState) -> ClientIdentity {
    let discovery = InstallationDiscovery::discover();
    let installed_dlcs = discovery
        .game_dir
        .map(|dir| scan_installed_dlcs(&dir, &discovery.steam_library_dirs))
        .map(|report| {
            report
                .inventory
                .owned()
                .iter()
                .map(|id| rr_protocol::dlc::descriptor(*id).tag.to_owned())
                .collect()
        })
        .unwrap_or_default();

    ClientIdentity {
        ea_account_id: state.settings.ea_account_id.clone(),
        persona_id: state.settings.persona_id,
        display_name: state.settings.effective_display_name(),
        avatar_bytes: state.settings.avatar_game_jpeg.clone(),
        installed_dlcs,
    }
}

#[allow(clippy::too_many_lines)]
fn run_join_effect(state: &AppState, effect: JoinEffect) -> Task<Message> {
    match effect {
        JoinEffect::FetchPublicDirectory { worker_base_url } => Task::perform(
            async move { global_join_runtime().fetch_public_directory(worker_base_url).await },
            |res| Message::Join(JoinMessage::PublicDirectoryLoaded(res)),
        ),
        JoinEffect::ConnectPublic { entry } => {
            let identity = build_client_identity(state);
            let paths = state.paths.clone();
            Task::perform(
                async move { global_join_runtime().connect_public(entry, identity, paths).await },
                |res| Message::Join(JoinMessage::ConnectionFinished(res)),
            )
        }
        JoinEffect::ConnectPrivate {
            worker_base_url,
            server_name,
            password,
        } => {
            let identity = build_client_identity(state);
            let paths = state.paths.clone();
            Task::perform(
                async move {
                    global_join_runtime()
                        .connect_private(worker_base_url, server_name, password, identity, paths)
                        .await
                },
                |res| Message::Join(JoinMessage::ConnectionFinished(res)),
            )
        }
        JoinEffect::ConnectLocalHost { server_name } => {
            let identity = build_client_identity(state);
            let paths = state.paths.clone();
            Task::perform(
                async move {
                    let Some((hosted_name, info, addr)) =
                        global_host_runtime().active_local_endpoint().await
                    else {
                        return Err(crate::join::JoinConnectFailure::Error(format!(
                            "Hosted server \"{server_name}\" is no longer running."
                        )));
                    };
                    global_join_runtime()
                        .connect_local_host(hosted_name, info, addr, identity, paths)
                        .await
                },
                |res| Message::Join(JoinMessage::ConnectionFinished(res)),
            )
        }
        JoinEffect::Disconnect => Task::perform(
            async { global_join_runtime().disconnect().await },
            |()| Message::Join(JoinMessage::Disconnected),
        ),
        JoinEffect::RefreshSessions => Task::perform(
            async { global_join_runtime().refresh_sessions().await },
            |res| Message::Join(JoinMessage::SessionsRefreshed(res)),
        ),
        JoinEffect::ApplySessionPreference {
            preference,
            session_name,
            session_password,
        } => Task::perform(
            async move {
                global_join_runtime()
                    .apply_session_preference(preference, session_name, session_password)
                    .await
            },
            |res| Message::Join(JoinMessage::PreferenceApplied(res)),
        ),
        JoinEffect::ApplyPreferenceAndLaunch {
            preference,
            session_name,
            session_password,
            launch_options,
        } => Task::perform(
            async move {
                global_join_runtime()
                    .apply_preference_and_launch(
                        preference,
                        session_name,
                        session_password,
                        launch_options,
                    )
                    .await
            },
            |res| Message::Join(JoinMessage::LaunchFinished(res)),
        ),
        JoinEffect::UpdateSessionPassword { gid, new_password } => Task::perform(
            async move {
                global_join_runtime()
                    .update_session_password(gid, new_password)
                    .await
            },
            |res| Message::Join(JoinMessage::HostSessionPasswordUpdated(res)),
        ),
        JoinEffect::LaunchGame(options) => Task::perform(
            async move { global_join_runtime().launch_game(options).await },
            |res| Message::Join(JoinMessage::LaunchFinished(res)),
        ),
        JoinEffect::CopyToClipboard(text) => iced::clipboard::write(text),
        JoinEffect::PersistLaunchArgs(_) | JoinEffect::SetTrayStatus(_) => Task::none(),
    }
}

fn run_settings_effect(state: &AppState, effect: SettingsEffect) -> Task<Message> {
    match effect {
        SettingsEffect::OpenAvatarFilePicker => Task::perform(
            async {
                tokio::task::spawn_blocking(pick_avatar_file_blocking)
                    .await
                    .unwrap_or_else(|err| Err(format!("file picker failed: {err}")))
            },
            |res| Message::Settings(SettingsMessage::AvatarPicked(res)),
        ),
        SettingsEffect::ProcessAvatarFile(path) => {
            let paths = state.paths.clone();
            let mut config = state.config.clone();
            Task::perform(
                async move {
                    tokio::task::spawn_blocking(move || {
                        let manager = LocalAvatarManager::new(paths);
                        let _info = manager
                            .set_from_file(&path, &mut config)
                            .map_err(|err| err.to_string())?;
                        let ui = manager
                            .load_ui_png()
                            .map_err(|err| err.to_string())?
                            .ok_or_else(|| "missing processed UI avatar".to_owned())?;
                        let game = manager
                            .load_game_jpeg()
                            .map_err(|err| err.to_string())?
                            .ok_or_else(|| "missing processed game avatar".to_owned())?;
                        Ok(Some((ui, game)))
                    })
                    .await
                    .unwrap_or_else(|err| Err(format!("avatar processing failed: {err}")))
                },
                |res| Message::Settings(SettingsMessage::AvatarProcessed(res)),
            )
        }
        SettingsEffect::RemoveLocalAvatar => {
            let paths = state.paths.clone();
            let mut config = state.config.clone();
            Task::perform(
                async move {
                    tokio::task::spawn_blocking(move || {
                        let manager = LocalAvatarManager::new(paths);
                        let _ = manager.remove(&mut config).map_err(|err| err.to_string())?;
                        Ok(None)
                    })
                    .await
                    .unwrap_or_else(|err| Err(format!("avatar removal failed: {err}")))
                },
                |res| Message::Settings(SettingsMessage::AvatarProcessed(res)),
            )
        }
        SettingsEffect::SyncAvatarToHost(avatar_jpeg) => Task::perform(
            async move {
                let _ = global_join_runtime().update_avatar(avatar_jpeg).await;
            },
            |()| Message::NoOp,
        ),
        SettingsEffect::GenerateBugReport => {
            let context = format!(
                "tab={:?}, connected={}, hosting={}",
                state.active_tab,
                state.join.is_connected(),
                state.host.is_running()
            );
            Task::perform(
                async move {
                    let Some(handle) = events::logging_handle() else {
                        return Err("Logging handle is not available.".to_owned());
                    };
                    Ok(handle.generate_bug_report(&context, 200))
                },
                |res| Message::Settings(SettingsMessage::BugReportGenerated(res)),
            )
        }
        SettingsEffect::CopyToClipboard(text) => iced::clipboard::write(text),
        SettingsEffect::OpenLogsFolder => {
            open_folder_best_effort(&state.paths.logs_dir());
            Task::none()
        }
        SettingsEffect::PersistNickname(_) | SettingsEffect::PersistAutoCheck(_) => Task::none(),
    }
}

fn pick_avatar_file_blocking() -> Result<std::path::PathBuf, String> {
    #[cfg(windows)]
    {
        rfd::FileDialog::new()
            .add_filter("Images", &["png", "jpg", "jpeg", "webp"])
            .pick_file()
            .ok_or_else(String::new)
    }
    #[cfg(not(windows))]
    {
        Err("File picker is only supported on Windows.".to_owned())
    }
}

fn run_host_effect(state: &AppState, effect: HostEffect) -> Task<Message> {
    match effect {
        HostEffect::StartServer(req) => {
            let paths = state.paths.clone();
            Task::perform(
                async move { global_host_runtime().start(paths, req).await },
                |res| Message::Host(HostMessage::ServerStarted(res)),
            )
        }
        HostEffect::StopServer => Task::perform(
            async { global_host_runtime().stop().await },
            |()| Message::Host(HostMessage::ServerStopped),
        ),
        HostEffect::RefreshPing => Task::perform(
            async {
                global_host_runtime().trigger_ping_refresh().await;
            },
            |()| Message::NoOp,
        ),
        HostEffect::PollTelemetry => Task::perform(
            async { global_host_runtime().poll_snapshot().await },
            |opt| match opt {
                Some(snap) => Message::Host(HostMessage::TelemetryPolled(snap)),
                None => Message::NoOp,
            },
        ),
        HostEffect::KickPlayer { uid } => Task::perform(
            async move { global_host_runtime().kick_player(uid).await },
            |res| Message::Host(HostMessage::ModerationFinished(res)),
        ),
        HostEffect::BanPlayer { uid, ea_account_id } => Task::perform(
            async move { global_host_runtime().ban_player(uid, ea_account_id).await },
            |res| Message::Host(HostMessage::ModerationFinished(res)),
        ),
        HostEffect::UnbanAccount { ea_account_id } => Task::perform(
            async move { global_host_runtime().unban_account(&ea_account_id).await },
            |res| Message::Host(HostMessage::ModerationFinished(res)),
        ),
        HostEffect::ClearConsole => Task::perform(
            async { global_host_runtime().clear_console().await },
            |()| Message::NoOp,
        ),
        HostEffect::CopyToClipboard(text) => iced::clipboard::write(text),
        HostEffect::ConfigureFirewall => Task::perform(
            async {
                tokio::task::spawn_blocking(configure_firewall_blocking)
                    .await
                    .unwrap_or_else(|err| Err(format!("firewall task failed: {err}")))
            },
            |res| Message::Host(HostMessage::FirewallFixFinished(res)),
        ),
        HostEffect::OpenLogsFolder => {
            open_folder_best_effort(&state.paths.logs_dir());
            Task::none()
        }
        HostEffect::PersistHostConfig { .. }
        | HostEffect::SetTrayStatus(_)
        | HostEffect::AutoJoinHostedServer { .. } => Task::none(),
    }
}

fn configure_firewall_blocking() -> Result<String, String> {
    #[cfg(windows)]
    {
        let app_exe = std::env::current_exe().map_err(|err| err.to_string())?;
        let targets = rr_system::FirewallTargets {
            app_exe,
            game_exe: rr_system::InstallationDiscovery::discover().game_exe,
        };
        let manager = rr_system::FirewallManager::windows_defender();
        let report = manager
            .ensure_rules(&targets)
            .map_err(|err| err.to_string())?;
        if report.all_configured {
            Ok("Windows Defender Firewall rules configured.".to_owned())
        } else {
            Err("Some firewall rules could not be applied. Run as administrator and retry.".to_owned())
        }
    }
    #[cfg(not(windows))]
    {
        Ok("Firewall configuration is only required on Windows.".to_owned())
    }
}

fn open_folder_best_effort(path: &std::path::Path) {
    let _ = std::fs::create_dir_all(path);
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(path).spawn();
    }
}

fn update_tray_tooltip(status: TrayStatus, i18n: &I18n) {
    tray::update_local_tooltip(status, i18n);
}

fn spawn_update_check(
    paths: AppPaths,
    mut config: AppConfig,
    mode: UpdateCheckMode,
) -> Task<Message> {
    Task::perform(
        async move {
            let current = SemVer::parse(APP_VERSION).map_err(|err| err.to_string())?;
            let client = UpdaterClient::new(&UpdaterConfig::default()).map_err(|err| err.to_string())?;
            client
                .check_for_updates(&current, mode, &mut config, Some(&paths))
                .await
                .map_err(|err| err.to_string())
        },
        Message::UpdateCheckFinished,
    )
}

fn subscription(state: &AppState) -> Subscription<Message> {
    let opened = window::open_events().map(Message::WindowOpened);
    let close_reqs = window::close_requests().map(Message::WindowCloseRequested);
    let theme_changes = iced::system::theme_changes().map(|mode| match mode {
        iced::theme::Mode::Dark => Message::SystemThemeChanged(SystemTheme::Dark),
        iced::theme::Mode::Light | iced::theme::Mode::None => {
            Message::SystemThemeChanged(SystemTheme::Light)
        }
    });
    let shell_events = events::shell_events_subscription().map(|ev| match ev {
        ShellEvent::Tray(cmd) => Message::Tray(cmd),
        ShellEvent::ExternalWakeup => Message::ExternalWakeup,
    });

    let mut subs = vec![opened, close_reqs, theme_changes, shell_events];
    if state.needs_second_tick() {
        subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick1s));
    }
    if state.join.fps_cap_dirty {
        subs.push(iced::event::listen_with(|event, _status, _window| match event {
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(_)) => {
                Some(Message::PointerOrTabBlurCheck)
            }
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Tab),
                ..
            }) => Some(Message::PointerOrTabBlurCheck),
            _ => None,
        }));
    }
    Subscription::batch(subs)
}
