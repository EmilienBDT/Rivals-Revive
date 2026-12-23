//! Atomic, resilient JSON configuration storage for Rivals Revive.
//!
//! Loading falls back field-by-field when a file has been partially corrupted
//! or hand-edited, preserving valid user preferences while repairing broken
//! values. Passwords and authentication tokens are intentionally never stored
//! in this plaintext configuration file.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rr_api_types::{
    DEFAULT_MAX_PLAYERS, MAX_PLAYER_NAME_LEN, ServerVisibility, validate_max_players,
    validate_relay_url, validate_server_name,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::CoreError;
use crate::paths::AppPaths;

/// Current configuration schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default Cloudflare Worker base URL used by the directory client.
pub const DEFAULT_WORKER_URL: &str = "https://rivals-revive-directory.ebonightfr.workers.dev";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Application color theme preference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    /// Follow the operating system theme (default).
    #[default]
    System,
    /// Force light theme.
    Light,
    /// Force dark theme.
    Dark,
}

/// Behavior applied when the user clicks the native window close button.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseBehavior {
    /// Hide the window to the system tray (default).
    #[default]
    MinimizeToTray,
    /// Clean up redirects/servers and terminate the application.
    Exit,
}

/// User profile preferences independent of EA App state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    /// Optional custom nickname (defaults to the detected EA nickname when unset).
    pub nickname: Option<String>,
    /// Optional avatar filename inside `avatars/`.
    pub avatar_file: Option<String>,
}

/// Visual, tray, and localization preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppearanceConfig {
    /// Selected color theme (`system`, `light`, or `dark`).
    pub theme: ThemePreference,
    /// Action taken when closing the main window.
    pub close_behavior: CloseBehavior,
    /// Optional explicit locale tag (e.g. `"en"`, `"fr"`); `None` follows OS locale.
    pub locale: Option<String>,
}

/// Auto-updater settings and single-notification state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatesConfig {
    /// Whether automatic update checks run at startup.
    pub auto_check: bool,
    /// Latest version string that was already notified once (never notified again).
    pub last_notified_version: Option<String>,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            auto_check: true,
            last_notified_version: None,
        }
    }
}

/// Game launch options passed through EA App.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchConfig {
    /// Advanced command-line options forwarded when launching via EA App.
    pub ea_advanced_args: String,
    /// Optional manually selected career save ID (`PersonaId`).
    pub career_save_override: Option<u64>,
}

/// Remembered non-sensitive host settings (passwords are never persisted in plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConfig {
    /// Last server display name entered in the Host tab.
    pub server_name: String,
    /// Public or private server visibility.
    pub visibility: ServerVisibility,
    /// Maximum total server players (`0` = unlimited; each `AllDrive` session caps at `6`).
    pub max_players: u16,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            server_name: String::new(),
            visibility: ServerVisibility::Private,
            max_players: DEFAULT_MAX_PLAYERS,
        }
    }
}

/// Online directory endpoint settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerConfig {
    /// HTTPS base URL of the Rivals Revive Cloudflare Worker.
    pub base_url: String,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_WORKER_URL.to_string(),
        }
    }
}

/// Root persisted application configuration (`config.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Schema version used for forward migrations.
    pub schema_version: u32,
    /// User profile settings.
    pub profile: ProfileConfig,
    /// Theme, close behavior, and locale settings.
    pub appearance: AppearanceConfig,
    /// Update checker preferences.
    pub updates: UpdatesConfig,
    /// Game launch preferences.
    pub launch: LaunchConfig,
    /// Non-sensitive remembered host parameters.
    pub host: HostConfig,
    /// Cloudflare Worker directory endpoint settings.
    pub worker: WorkerConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            profile: ProfileConfig::default(),
            appearance: AppearanceConfig::default(),
            updates: UpdatesConfig::default(),
            launch: LaunchConfig::default(),
            host: HostConfig::default(),
            worker: WorkerConfig::default(),
        }
    }
}

/// Diagnostic outcome returned alongside a loaded [`AppConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLoadReport {
    /// Loaded and sanitized configuration ready for use.
    pub config: AppConfig,
    /// Whether `config.json` existed on disk.
    pub file_existed: bool,
    /// Whether the root file was unparseable JSON and reset to defaults.
    pub corrupted_file: bool,
    /// Number of individual fields that fell back to defaults due to invalid types/values.
    pub recovered_fields: usize,
}

impl AppConfig {
    /// Loads `config.json` from `paths`, falling back gracefully on missing or invalid data.
    ///
    /// # Errors
    /// Returns [`CoreError::Io`] only for unexpected filesystem errors other than `NotFound`.
    pub fn load(paths: &AppPaths) -> Result<ConfigLoadReport, CoreError> {
        Self::load_from_path(&paths.config_file())
    }

    /// Loads configuration from an explicit file path with field-by-field fallback.
    ///
    /// # Errors
    /// Returns [`CoreError::Io`] only for unexpected filesystem errors other than `NotFound`.
    pub fn load_from_path(path: &Path) -> Result<ConfigLoadReport, CoreError> {
        let raw = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(ConfigLoadReport {
                    config: Self::default(),
                    file_existed: false,
                    corrupted_file: false,
                    recovered_fields: 0,
                });
            }
            Err(source) => {
                return Err(CoreError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };

        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw) else {
            tracing::warn!(
                path = %path.display(),
                "configuration file is corrupted or not a JSON object; using defaults"
            );
            return Ok(ConfigLoadReport {
                config: Self::default(),
                file_existed: true,
                corrupted_file: true,
                recovered_fields: 0,
            });
        };

        let mut recovered = 0usize;
        let schema_version = match root.get("schema_version") {
            Some(val) => match serde_json::from_value::<u32>(val.clone()) {
                Ok(ver) if ver < CONFIG_SCHEMA_VERSION => {
                    tracing::info!(
                        from = ver,
                        to = CONFIG_SCHEMA_VERSION,
                        "migrating configuration schema version"
                    );
                    CONFIG_SCHEMA_VERSION
                }
                Ok(ver) => ver,
                Err(_) => {
                    recovered += 1;
                    tracing::warn!(
                        field = "schema_version",
                        "invalid config field; using default"
                    );
                    CONFIG_SCHEMA_VERSION
                }
            },
            None => CONFIG_SCHEMA_VERSION,
        };

        let profile = parse_profile(&root, &mut recovered);
        let appearance = parse_appearance(&root, &mut recovered);
        let updates = parse_updates(&root, &mut recovered);
        let launch = parse_launch(&root, &mut recovered);
        let host = parse_host(&root, &mut recovered);
        let worker = parse_worker(&root, &mut recovered);

        Ok(ConfigLoadReport {
            config: Self {
                schema_version,
                profile,
                appearance,
                updates,
                launch,
                host,
                worker,
            },
            file_existed: true,
            corrupted_file: false,
            recovered_fields: recovered,
        })
    }

    /// Persists `self` atomically into `paths.config_file()`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if directory creation, serialization, sync, or rename fails.
    pub fn save(&self, paths: &AppPaths) -> Result<(), CoreError> {
        self.save_to_path(&paths.config_file())
    }

    /// Persists `self` atomically to `path` (temp file in same directory + `sync_all` + rename).
    ///
    /// # Errors
    /// Returns [`CoreError`] if writing, syncing, or renaming fails.
    pub fn save_to_path(&self, path: &Path) -> Result<(), CoreError> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|source| CoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

        let mut payload = serde_json::to_string_pretty(self)?;
        payload.push('\n');

        let tmp_path = unique_temp_path(parent);
        let write_result = write_and_sync(&tmp_path, payload.as_bytes());
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(source) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }
}

fn unique_temp_path(dir: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    dir.join(format!(".config.{pid}.{seq}.tmp"))
}

fn write_and_sync(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let mut file = File::create(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn section_map<'a>(
    root: &'a Map<String, Value>,
    key: &str,
    recovered: &mut usize,
) -> Option<&'a Map<String, Value>> {
    match root.get(key) {
        None => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            *recovered += 1;
            tracing::warn!(
                section = key,
                "invalid config section; using section defaults"
            );
            None
        }
    }
}

fn read_field<T, F>(
    section: Option<&Map<String, Value>>,
    field_path: &str,
    key: &str,
    default: T,
    is_valid: F,
    recovered: &mut usize,
) -> T
where
    T: DeserializeOwned,
    F: Fn(&T) -> bool,
{
    let Some(map) = section else {
        return default;
    };
    let Some(raw_val) = map.get(key) else {
        return default;
    };
    match serde_json::from_value::<T>(raw_val.clone()) {
        Ok(parsed) if is_valid(&parsed) => parsed,
        _ => {
            *recovered += 1;
            tracing::warn!(
                field = field_path,
                "invalid config field; falling back to default"
            );
            default
        }
    }
}

fn parse_profile(root: &Map<String, Value>, recovered: &mut usize) -> ProfileConfig {
    let sec = section_map(root, "profile", recovered);
    let defaults = ProfileConfig::default();
    ProfileConfig {
        nickname: read_field(
            sec,
            "profile.nickname",
            "nickname",
            defaults.nickname,
            |opt| match opt {
                None => true,
                Some(name) => {
                    let trimmed = name.trim();
                    !trimmed.is_empty() && trimmed.chars().count() <= MAX_PLAYER_NAME_LEN
                }
            },
            recovered,
        ),
        avatar_file: read_field(
            sec,
            "profile.avatar_file",
            "avatar_file",
            defaults.avatar_file,
            |opt| opt.as_ref().is_none_or(|s| !s.trim().is_empty()),
            recovered,
        ),
    }
}

fn parse_appearance(root: &Map<String, Value>, recovered: &mut usize) -> AppearanceConfig {
    let sec = section_map(root, "appearance", recovered);
    let defaults = AppearanceConfig::default();
    AppearanceConfig {
        theme: read_field(
            sec,
            "appearance.theme",
            "theme",
            defaults.theme,
            |_| true,
            recovered,
        ),
        close_behavior: read_field(
            sec,
            "appearance.close_behavior",
            "close_behavior",
            defaults.close_behavior,
            |_| true,
            recovered,
        ),
        locale: read_field(
            sec,
            "appearance.locale",
            "locale",
            defaults.locale,
            |opt| opt.as_ref().is_none_or(|s| !s.trim().is_empty()),
            recovered,
        ),
    }
}

fn parse_updates(root: &Map<String, Value>, recovered: &mut usize) -> UpdatesConfig {
    let sec = section_map(root, "updates", recovered);
    let defaults = UpdatesConfig::default();
    UpdatesConfig {
        auto_check: read_field(
            sec,
            "updates.auto_check",
            "auto_check",
            defaults.auto_check,
            |_| true,
            recovered,
        ),
        last_notified_version: read_field(
            sec,
            "updates.last_notified_version",
            "last_notified_version",
            defaults.last_notified_version,
            |opt| opt.as_ref().is_none_or(|s| !s.trim().is_empty()),
            recovered,
        ),
    }
}

fn parse_launch(root: &Map<String, Value>, recovered: &mut usize) -> LaunchConfig {
    let sec = section_map(root, "launch", recovered);
    let defaults = LaunchConfig::default();
    LaunchConfig {
        ea_advanced_args: read_field(
            sec,
            "launch.ea_advanced_args",
            "ea_advanced_args",
            defaults.ea_advanced_args,
            |_| true,
            recovered,
        ),
        career_save_override: read_field(
            sec,
            "launch.career_save_override",
            "career_save_override",
            defaults.career_save_override,
            |_| true,
            recovered,
        ),
    }
}

fn parse_host(root: &Map<String, Value>, recovered: &mut usize) -> HostConfig {
    let sec = section_map(root, "host", recovered);
    let defaults = HostConfig::default();
    HostConfig {
        server_name: read_field(
            sec,
            "host.server_name",
            "server_name",
            defaults.server_name,
            |name| name.is_empty() || validate_server_name(name).is_ok(),
            recovered,
        ),
        visibility: read_field(
            sec,
            "host.visibility",
            "visibility",
            defaults.visibility,
            |_| true,
            recovered,
        ),
        max_players: read_field(
            sec,
            "host.max_players",
            "max_players",
            defaults.max_players,
            |&cap| validate_max_players(cap).is_ok(),
            recovered,
        ),
    }
}

fn parse_worker(root: &Map<String, Value>, recovered: &mut usize) -> WorkerConfig {
    let sec = section_map(root, "worker", recovered);
    let defaults = WorkerConfig::default();
    WorkerConfig {
        base_url: read_field(
            sec,
            "worker.base_url",
            "base_url",
            defaults.base_url,
            |url| validate_relay_url(url).is_ok(),
            recovered,
        ),
    }
}
