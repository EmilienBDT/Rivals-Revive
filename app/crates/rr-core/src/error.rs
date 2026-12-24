//! Error types exposed by `rr-core`.

use std::path::PathBuf;

/// Errors returned by core storage, configuration, security, and utility operations.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// Filesystem I/O failure tied to a specific path.
    #[error("filesystem error at '{path}': {source}")]
    Io {
        /// Path that caused the failure.
        path: PathBuf,
        /// Underlying operating system error.
        #[source]
        source: std::io::Error,
    },
    /// No local application data directory could be resolved from the environment.
    #[error("could not determine local application data directory")]
    MissingAppDataDir,
    /// JSON serialization failed while saving configuration or secret payloads.
    #[error("failed to serialize payload: {0}")]
    Serialize(#[from] serde_json::Error),
    /// A configuration value violated a domain constraint.
    #[error("invalid configuration value: {0}")]
    InvalidConfigValue(&'static str),
    /// Cryptographic operation failed (RNG, key derivation, DPAPI, or parameter bounds).
    #[error("cryptographic error: {0}")]
    Crypto(&'static str),
    /// A stored PHC password hash string is malformed or unsupported.
    #[error("invalid or unsupported password hash format")]
    InvalidHashFormat,
    /// Authenticated decryption or integrity check failed.
    #[error("decryption or authentication failed")]
    DecryptionFailed,
    /// Restrictive filesystem permissions / NTFS ACLs could not be applied.
    #[error("failed to apply restrictive permissions: {0}")]
    AclFailed(String),
    /// Internationalization catalog parsing or locale selection failed.
    #[error("internationalization error: {0}")]
    I18n(String),
    /// Avatar image validation, decoding, or encoding failed.
    #[error("avatar error: {0}")]
    Avatar(String),
}
