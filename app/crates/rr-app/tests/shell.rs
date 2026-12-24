//! Unit and state-machine integration tests for the `rr-app` native desktop shell.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use iced::{Theme, window};
use rr_app::icons::{decode_tray_icon_rgba, load_window_icon};
use rr_app::state::{AppState, Message, ShellEffect, Tab};
use rr_app::tray::{TrayCommand, TrayStatus, tray_tooltip_text};
use rr_core::{AppConfig, AppPaths, CloseBehavior, I18n, ThemePreference};
use rr_system::{ReleaseInfo, SemVer, SystemTheme, UpdateCheckOutcome};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-app-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_state(tmp: &TempDir, system_theme: SystemTheme) -> Result<AppState, Box<dyn Error>> {
    let paths = AppPaths::from_root(&tmp.0);
    let config = AppConfig::default();
    let i18n = I18n::from_selection(Some("en"), None)?;
    Ok(AppState::from_parts(paths, config, i18n, system_theme))
}

fn sample_release(version: &str) -> Result<ReleaseInfo, Box<dyn Error>> {
    Ok(ReleaseInfo {
        version: SemVer::parse(version)?,
        tag_name: format!("v{version}"),
        release_url: format!("https://github.com/EBONIGHTfr/Rivals-Revive/releases/tag/v{version}"),
        notes: "Test release".to_owned(),
        asset_name: "rivals-revive-windows-x64.exe".to_owned(),
        download_url: "https://example.com/rivals-revive-windows-x64.exe".to_owned(),
        asset_size: 1024,
        sha256_hex: None,
    })
}

#[test]
fn embedded_concept_a_icons_decode_cleanly() -> TestResult {
    assert!(load_window_icon().is_some());
    let (rgba, width, height) =
        decode_tray_icon_rgba().ok_or("failed to decode embedded tray icon")?;
    assert!(width > 0 && height > 0);
    assert_eq!(rgba.len(), usize::try_from(width * height * 4)?);
    Ok(())
}

#[test]
fn tab_navigation_switches_cleanly() -> TestResult {
    let tmp = TempDir::new("tabs")?;
    let mut state = make_state(&tmp, SystemTheme::Dark)?;
    assert_eq!(state.active_tab, Tab::Join);

    assert_eq!(
        state.apply_message(Message::SelectTab(Tab::Host)),
        Vec::<ShellEffect>::new()
    );
    assert_eq!(state.active_tab, Tab::Host);

    assert_eq!(
        state.apply_message(Message::SelectTab(Tab::Settings)),
        Vec::<ShellEffect>::new()
    );
    assert_eq!(state.active_tab, Tab::Settings);

    assert_eq!(
        state.apply_message(Message::SelectTab(Tab::Join)),
        Vec::<ShellEffect>::new()
    );
    assert_eq!(state.active_tab, Tab::Join);
    Ok(())
}

#[test]
fn theme_resolution_follows_system_and_persists_overrides() -> TestResult {
    let tmp = TempDir::new("theme")?;
    let mut state = make_state(&tmp, SystemTheme::Dark)?;
    assert_eq!(state.config.appearance.theme, ThemePreference::System);
    assert_eq!(state.resolved_theme(), Theme::Dark);

    let _ = state.apply_message(Message::SystemThemeChanged(SystemTheme::Light));
    assert_eq!(state.resolved_theme(), Theme::Light);

    let _ = state.apply_message(Message::SetThemePreference(ThemePreference::Dark));
    assert_eq!(state.resolved_theme(), Theme::Dark);
    assert_eq!(
        AppConfig::load(&state.paths)?.config.appearance.theme,
        ThemePreference::Dark
    );

    let _ = state.apply_message(Message::SetThemePreference(ThemePreference::Light));
    assert_eq!(state.resolved_theme(), Theme::Light);
    assert_eq!(
        AppConfig::load(&state.paths)?.config.appearance.theme,
        ThemePreference::Light
    );
    Ok(())
}

#[test]
fn close_request_minimizes_to_tray_by_default_and_exits_when_configured() -> TestResult {
    let tmp = TempDir::new("close")?;
    let mut state = make_state(&tmp, SystemTheme::Dark)?;
    let win_id = window::Id::unique();

    let _ = state.apply_message(Message::WindowOpened(win_id));
    assert_eq!(state.main_window_id, Some(win_id));
    assert_eq!(
        state.config.appearance.close_behavior,
        CloseBehavior::MinimizeToTray
    );

    let close_effects = state.apply_message(Message::WindowCloseRequested(win_id));
    assert_eq!(close_effects, vec![ShellEffect::HideWindowToTray]);
    assert!(state.window_hidden_to_tray);

    let tray_open = state.apply_message(Message::Tray(TrayCommand::OpenWindow));
    assert_eq!(tray_open, vec![ShellEffect::RestoreWindow]);
    assert!(!state.window_hidden_to_tray);

    let _ = state.apply_message(Message::WindowCloseRequested(win_id));
    assert!(state.window_hidden_to_tray);
    let wake_effects = state.apply_message(Message::ExternalWakeup);
    assert_eq!(wake_effects, vec![ShellEffect::RestoreWindow]);
    assert!(!state.window_hidden_to_tray);

    let tray_quit = state.apply_message(Message::Tray(TrayCommand::QuitApp));
    assert_eq!(tray_quit, vec![ShellEffect::ShutdownAndExit]);

    let _ = state.apply_message(Message::SetCloseBehavior(CloseBehavior::Exit));
    assert_eq!(
        AppConfig::load(&state.paths)?.config.appearance.close_behavior,
        CloseBehavior::Exit
    );
    let exit_effects = state.apply_message(Message::WindowCloseRequested(win_id));
    assert_eq!(exit_effects, vec![ShellEffect::ShutdownAndExit]);
    Ok(())
}

#[test]
fn update_banner_shows_only_on_update_available_and_dismisses_cleanly() -> TestResult {
    let tmp = TempDir::new("updates")?;
    let mut state = make_state(&tmp, SystemTheme::Light)?;
    let release = sample_release("0.2.0")?;

    let _ = state.apply_message(Message::UpdateCheckFinished(Ok(
        UpdateCheckOutcome::UpdateAvailable {
            release: release.clone(),
            should_notify_banner: true,
        },
    )));
    let banner = state
        .update_banner
        .as_ref()
        .ok_or("expected update banner")?;
    assert_eq!(banner.version, "0.2.0");

    let _ = state.apply_message(Message::DismissUpdateBanner);
    assert!(state.update_banner.is_none());

    let _ = state.apply_message(Message::UpdateCheckFinished(Ok(
        UpdateCheckOutcome::AlreadyNotifiedSilenced {
            release: release.clone(),
        },
    )));
    assert!(state.update_banner.is_none());

    let _ = state.apply_message(Message::UpdateCheckFinished(Ok(
        UpdateCheckOutcome::UpToDate {
            current: SemVer::parse("0.1.0")?,
            latest: SemVer::parse("0.1.0")?,
        },
    )));
    assert!(state.update_banner.is_none());

    let _ = state.apply_message(Message::UpdateCheckFinished(Ok(
        UpdateCheckOutcome::SkippedAutoDisabled,
    )));
    assert!(state.update_banner.is_none());
    Ok(())
}

#[test]
fn tray_tooltip_uses_i18n_catalog() -> TestResult {
    let i18n = I18n::from_selection(Some("en"), None)?;
    assert!(tray_tooltip_text(TrayStatus::Idle, &i18n).contains("Rivals Revive"));
    assert!(tray_tooltip_text(TrayStatus::Hosting, &i18n).contains("Hosting"));
    assert!(tray_tooltip_text(TrayStatus::Connected, &i18n).contains("Connected"));
    Ok(())
}
