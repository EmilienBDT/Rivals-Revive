//! Integration tests for local storage layout and atomic resilient config loading.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rr_api_types::{DEFAULT_MAX_PLAYERS, ServerVisibility};
use rr_core::{
    AppConfig, AppPaths, CONFIG_SCHEMA_VERSION, CloseBehavior, DEFAULT_WORKER_URL, ThemePreference,
};

type TestResult = Result<(), Box<dyn Error>>;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("rr-core-test-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn ensure_dirs_creates_expected_layout() -> TestResult {
    let tmp = TestDir::new("layout")?;
    let paths = AppPaths::from_root(tmp.path().join("RivalsRevive"));
    paths.ensure_dirs()?;
    // Calling ensure_dirs twice must be idempotent.
    paths.ensure_dirs()?;

    assert!(paths.root().is_dir());
    assert!(paths.pki_dir().is_dir());
    assert!(paths.logs_dir().is_dir());
    assert!(paths.avatars_dir().is_dir());
    assert!(paths.save_backups_dir().is_dir());
    assert!(paths.data_dir().is_dir());
    assert_eq!(paths.config_file(), paths.root().join("config.json"));
    Ok(())
}

#[test]
fn defaults_match_project_requirements() {
    let cfg = AppConfig::default();
    assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
    assert_eq!(cfg.appearance.theme, ThemePreference::System);
    assert_eq!(cfg.appearance.close_behavior, CloseBehavior::MinimizeToTray);
    assert_eq!(cfg.appearance.locale, None);
    assert!(cfg.updates.auto_check);
    assert_eq!(cfg.updates.last_notified_version, None);
    assert_eq!(cfg.host.visibility, ServerVisibility::Private);
    assert_eq!(cfg.host.max_players, DEFAULT_MAX_PLAYERS);
    assert_eq!(cfg.worker.base_url, DEFAULT_WORKER_URL);
}

#[test]
fn missing_config_returns_defaults_without_error() -> TestResult {
    let tmp = TestDir::new("missing")?;
    let paths = AppPaths::from_root(tmp.path());
    let report = AppConfig::load(&paths)?;

    assert!(!report.file_existed);
    assert!(!report.corrupted_file);
    assert_eq!(report.recovered_fields, 0);
    assert_eq!(report.config, AppConfig::default());
    Ok(())
}

#[test]
fn atomic_save_and_reload_roundtrip_leaves_no_temp_files() -> TestResult {
    let tmp = TestDir::new("roundtrip")?;
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs()?;

    let mut cfg = AppConfig::default();
    cfg.profile.nickname = Some("EBONIGHTfr".to_string());
    cfg.profile.avatar_file = Some("avatar.png".to_string());
    cfg.appearance.theme = ThemePreference::Dark;
    cfg.appearance.close_behavior = CloseBehavior::Exit;
    cfg.appearance.locale = Some("en".to_string());
    cfg.updates.auto_check = false;
    cfg.updates.last_notified_version = Some("0.2.0".to_string());
    cfg.launch.ea_advanced_args = "-GameTime.MaxSimFps 60".to_string();
    cfg.launch.career_save_override = Some(1_006_431_274_704);
    cfg.host.server_name = "Redview Drift".to_string();
    cfg.host.visibility = ServerVisibility::Public;
    cfg.host.max_players = 8;
    cfg.save(&paths)?;

    // Second save must cleanly replace the existing file atomically.
    cfg.host.max_players = 10;
    cfg.save(&paths)?;

    let report = AppConfig::load(&paths)?;
    assert!(report.file_existed);
    assert!(!report.corrupted_file);
    assert_eq!(report.recovered_fields, 0);
    assert_eq!(report.config, cfg);

    // Ensure no leftover temporary `.tmp` file remains in the directory.
    let mut tmp_files = 0usize;
    for entry in fs::read_dir(paths.root())? {
        let name = entry?.file_name();
        if name.to_string_lossy().ends_with(".tmp") {
            tmp_files += 1;
        }
    }
    assert_eq!(tmp_files, 0);
    Ok(())
}

#[test]
fn corrupted_json_falls_back_to_defaults() -> TestResult {
    let tmp = TestDir::new("corrupt")?;
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs()?;
    fs::write(paths.config_file(), "{ broken json")?;

    let report = AppConfig::load(&paths)?;
    assert!(report.file_existed);
    assert!(report.corrupted_file);
    assert_eq!(report.config, AppConfig::default());
    Ok(())
}

#[test]
fn field_by_field_fallback_preserves_valid_values() -> TestResult {
    let tmp = TestDir::new("partial")?;
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs()?;

    let mixed_json = r#"{
        "schema_version": 1,
        "unknown_future_field": true,
        "profile": {
            "nickname": "RedviewRacer"
        },
        "appearance": {
            "theme": "dark",
            "close_behavior": 123
        },
        "updates": {
            "auto_check": "yes",
            "last_notified_version": "0.2.0"
        },
        "launch": {
            "ea_advanced_args": "-GameTime.MaxSimFps 60"
        },
        "host": {
            "max_players": 99999
        },
        "worker": {
            "base_url": "http://insecure.example.com"
        }
    }"#;
    fs::write(paths.config_file(), mixed_json)?;

    let report = AppConfig::load(&paths)?;
    assert!(report.file_existed);
    assert!(!report.corrupted_file);
    assert_eq!(report.recovered_fields, 4);

    let cfg = report.config;
    assert_eq!(cfg.profile.nickname.as_deref(), Some("RedviewRacer"));
    assert_eq!(cfg.appearance.theme, ThemePreference::Dark);
    assert_eq!(cfg.appearance.close_behavior, CloseBehavior::MinimizeToTray);
    assert!(cfg.updates.auto_check);
    assert_eq!(cfg.updates.last_notified_version.as_deref(), Some("0.2.0"));
    assert_eq!(cfg.launch.ea_advanced_args, "-GameTime.MaxSimFps 60");
    assert_eq!(cfg.host.max_players, DEFAULT_MAX_PLAYERS);
    assert_eq!(cfg.worker.base_url, DEFAULT_WORKER_URL);
    Ok(())
}

#[test]
fn schema_migration_upgrades_older_version() -> TestResult {
    let tmp = TestDir::new("migration")?;
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs()?;
    fs::write(
        paths.config_file(),
        r#"{ "schema_version": 0, "profile": { "nickname": "MigratedUser" } }"#,
    )?;

    let report = AppConfig::load(&paths)?;
    assert!(report.file_existed);
    assert!(!report.corrupted_file);
    assert_eq!(report.recovered_fields, 0);
    assert_eq!(report.config.schema_version, CONFIG_SCHEMA_VERSION);
    assert_eq!(
        report.config.profile.nickname.as_deref(),
        Some("MigratedUser")
    );
    Ok(())
}
