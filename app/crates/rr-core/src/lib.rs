//! Core utilities for Rivals Revive: configuration, security/crypto, i18n,
//! structured logging with secret redaction, and avatar processing.

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod paths;

pub use config::{
    AppConfig, AppearanceConfig, CONFIG_SCHEMA_VERSION, CloseBehavior, ConfigLoadReport,
    DEFAULT_WORKER_URL, HostConfig, LaunchConfig, ProfileConfig, ThemePreference, UpdatesConfig,
    WorkerConfig,
};
pub use error::CoreError;
pub use paths::{AppPaths, HOME_ENV_VAR};

/// Public display name of the application.
pub const APP_NAME: &str = "Rivals Revive";

/// Primary author handle displayed in application metadata.
pub const APP_AUTHOR: &str = "EBONIGHTfr";

/// SPDX license identifier for the project.
pub const APP_LICENSE: &str = "MPL-2.0";

/// Current application version read from Cargo metadata.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_constants_are_consistent() {
        assert_eq!(APP_NAME, "Rivals Revive");
        assert_eq!(APP_AUTHOR, "EBONIGHTfr");
        assert_eq!(APP_LICENSE, "MPL-2.0");
        assert_ne!(APP_VERSION, "");
        assert_eq!(rr_api_types::API_VERSION, "v1");
    }
}
