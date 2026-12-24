//! Native Windows 10/11 desktop shell for Rivals Revive (`iced`).

#![deny(unsafe_code)]

pub mod events;
pub mod icons;
pub mod state;
pub mod tray;
pub mod view;

use iced::{Size, Subscription, Task, window};
use rr_core::{APP_VERSION, AppConfig, AppPaths, I18n};
use rr_system::{SemVer, SystemTheme, UpdateCheckMode, UpdaterClient, UpdaterConfig, detect_system_theme};

use crate::events::ShellEvent;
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
    let state = AppState::from_parts(paths.clone(), config.clone(), i18n, system_theme);
    let initial_task = if auto_check_enabled {
        spawn_update_check(paths, config, UpdateCheckMode::Automatic)
    } else {
        Task::none()
    };
    (state, initial_task)
}

fn update(state: &mut AppState, message: Message) -> Task<Message> {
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
                tasks.push(iced::exit());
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
        }
    }

    Task::batch(tasks)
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

fn subscription(_state: &AppState) -> Subscription<Message> {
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

    Subscription::batch([opened, close_reqs, theme_changes, shell_events])
}
