//! Core utilities for Rivals Revive: configuration, security/crypto, i18n,
//! structured logging with secret redaction, and avatar processing.

#![deny(unsafe_code)]

pub mod avatar;
pub mod config;
pub mod error;
pub mod i18n;
pub mod logging;
pub mod paths;
pub mod security;

pub use avatar::{
    GAME_AVATAR_DIM, JPEG_MAGIC, LocalAvatarManager, MAX_AVATAR_INPUT_DIM,
    MAX_AVATAR_INPUT_PIXELS, MAX_AVATAR_RAW_BYTES, MAX_GAME_AVATAR_JPEG_BYTES, PNG_MAGIC,
    PROFILE_AVATAR_GAME_FILE, PROFILE_AVATAR_UI_FILE, ProcessedAvatar, StoredAvatarInfo,
    UI_AVATAR_DIM, process_avatar_bytes, process_avatar_file,
};

pub use config::{
    AppConfig, AppearanceConfig, CONFIG_SCHEMA_VERSION, CloseBehavior, ConfigLoadReport,
    DEFAULT_WORKER_URL, HostConfig, LaunchConfig, ProfileConfig, ThemePreference, UpdatesConfig,
    WorkerConfig,
};
pub use error::CoreError;
pub use i18n::{
    DEFAULT_LOCALE, EN_FTL, FluentArg, I18n, PLANNED_LOCALES, detect_system_locale,
    normalize_locale_tag, validate_ftl_source,
};
pub use logging::{
    LogBuffer, LogEntry, LogFilter, LogLevel, LoggingConfig, LoggingHandle, build_subscriber,
    init_logging,
};
pub use paths::{AppPaths, HOME_ENV_VAR};
pub use security::{
    Argon2Params, LocalSecretStore, MasterKey, Redacted, decrypt_with_key, encrypt_with_key,
    generate_session_password, hash_password, hash_password_with_params, redact_secrets,
    restrict_path_to_current_user, verify_password,
};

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
