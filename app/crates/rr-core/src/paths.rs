//! Local application storage layout (`%LOCALAPPDATA%\RivalsRevive` on Windows,
//! XDG data directory on Linux / Ubuntu 24).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::CoreError;

/// Optional environment variable overriding the root storage directory (tests / portable mode).
pub const HOME_ENV_VAR: &str = "RIVALS_REVIVE_HOME";

/// Resolved filesystem layout for Rivals Revive runtime data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    /// Creates an [`AppPaths`] rooted at the provided directory.
    #[must_use]
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Resolves the storage root from [`HOME_ENV_VAR`] or platform defaults.
    ///
    /// # Errors
    /// Returns [`CoreError::MissingAppDataDir`] when no suitable environment variable is set.
    pub fn resolve() -> Result<Self, CoreError> {
        if let Some(custom) = non_empty_env(HOME_ENV_VAR) {
            return Ok(Self::from_root(custom));
        }
        resolve_platform_root().map(Self::from_root)
    }

    /// Root data directory (e.g. `%LOCALAPPDATA%\RivalsRevive`).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Path to the main configuration file (`config.json`).
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.root.join("config.json")
    }

    /// Directory holding the local TLS certificate and private key (`pki/`).
    #[must_use]
    pub fn pki_dir(&self) -> PathBuf {
        self.root.join("pki")
    }

    /// Directory holding rotating structured log files (`logs/`).
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// Directory holding cached player avatars (`avatars/`).
    #[must_use]
    pub fn avatars_dir(&self) -> PathBuf {
        self.root.join("avatars")
    }

    /// Directory holding daily career save backups (`save-backups/`).
    #[must_use]
    pub fn save_backups_dir(&self) -> PathBuf {
        self.root.join("save-backups")
    }

    /// Directory holding persistent server/client data (`data/`).
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }

    /// Ensures the root directory and all standard subdirectories exist.
    ///
    /// # Errors
    /// Returns [`CoreError::Io`] if any directory cannot be created.
    pub fn ensure_dirs(&self) -> Result<(), CoreError> {
        let dirs = [
            self.root.clone(),
            self.pki_dir(),
            self.logs_dir(),
            self.avatars_dir(),
            self.save_backups_dir(),
            self.data_dir(),
        ];
        for dir in dirs {
            fs::create_dir_all(&dir).map_err(|source| CoreError::Io { path: dir, source })?;
        }
        Ok(())
    }
}

fn non_empty_env(name: &str) -> Option<PathBuf> {
    let val = env::var_os(name)?;
    if val.is_empty() {
        None
    } else {
        Some(PathBuf::from(val))
    }
}

#[cfg(windows)]
fn resolve_platform_root() -> Result<PathBuf, CoreError> {
    if let Some(local) = non_empty_env("LOCALAPPDATA") {
        return Ok(local.join("RivalsRevive"));
    }
    if let Some(profile) = non_empty_env("USERPROFILE") {
        return Ok(profile.join("AppData").join("Local").join("RivalsRevive"));
    }
    Err(CoreError::MissingAppDataDir)
}

#[cfg(not(windows))]
fn resolve_platform_root() -> Result<PathBuf, CoreError> {
    if let Some(xdg) = non_empty_env("XDG_DATA_HOME") {
        return Ok(xdg.join("rivals-revive"));
    }
    if let Some(home) = non_empty_env("HOME") {
        return Ok(home.join(".local").join("share").join("rivals-revive"));
    }
    Err(CoreError::MissingAppDataDir)
}
