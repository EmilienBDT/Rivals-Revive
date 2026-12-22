//! Error types exposed by `rr-core`.

use std::path::PathBuf;

/// Errors returned by core storage, configuration, and utility operations.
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
    /// JSON serialization failed while saving configuration.
    #[error("failed to serialize configuration: {0}")]
    Serialize(#[from] serde_json::Error),
    /// A configuration value violated a domain constraint.
    #[error("invalid configuration value: {0}")]
    InvalidConfigValue(&'static str),
}
