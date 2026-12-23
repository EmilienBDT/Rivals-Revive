//! Typed OS integration errors with clear user-facing remediation summaries.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned by Windows/OS integration utilities (`hosts`, firewall, DNS,
/// process snapshots, career save backups, single-instance guard, launcher,
/// privileges, and auto-updater).
#[derive(Debug, Error)]
pub enum SystemError {
    /// Operation requires administrator privileges.
    #[error("administrator privileges required to {action}")]
    ElevationRequired {
        /// Human-readable description of the blocked action.
        action: String,
    },
    /// Rejected hostname or `hosts` entry due to anti-injection validation.
    #[error("invalid hosts entry: {0}")]
    InvalidHostEntry(String),
    /// Filesystem failure while reading, backing up, or writing the `hosts` file.
    #[error("hosts file I/O error at {path}: {source}")]
    HostsIo {
        /// Target path involved in the operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Post-write inspection did not confirm the expected redirection state.
    #[error("hosts redirection verification failed: {0}")]
    HostsVerificationFailed(String),
    /// Flushing the OS DNS resolver cache failed.
    #[error("DNS cache flush failed: {0}")]
    DnsFlushFailed(String),
    /// Windows Defender Firewall COM automation failed.
    #[error("Windows Defender Firewall COM error: {0}")]
    FirewallCom(String),
    /// Enumerating running OS processes failed.
    #[error("process snapshot failed: {0}")]
    ProcessSnapshot(String),
    /// Backing up career save files failed.
    #[error("career save backup I/O error at {path}: {source}")]
    SaveBackupIo {
        /// Target path involved in the save backup.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Single-instance mutex or wakeup event error.
    #[error("single-instance error: {0}")]
    SingleInstance(String),
    /// Precondition for launching the game was not satisfied.
    #[error("cannot launch game: {0}")]
    LaunchPrecondition(String),
    /// Launching the game via EA App, Steam, or executable failed.
    #[error("failed to launch game: {0}")]
    LaunchFailed(String),
    /// Querying or elevating process privileges failed.
    #[error("privilege check failed: {0}")]
    PrivilegeCheck(String),
    /// Checking the remote release manifest failed.
    #[error("update check failed: {0}")]
    UpdateCheckFailed(String),
    /// Downloading an update artifact failed.
    #[error("update download failed: {0}")]
    UpdateDownloadFailed(String),
    /// Downloaded update failed SHA-256 verification.
    #[error("update SHA-256 mismatch (expected {expected}, got {actual})")]
    UpdateChecksumMismatch {
        /// Expected hex SHA-256 digest.
        expected: String,
        /// Computed hex SHA-256 digest.
        actual: String,
    },
    /// Applying a verified update binary failed.
    #[error("failed to apply update: {0}")]
    UpdateApplyFailed(String),
    /// Feature is unavailable on the current operating system.
    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(String),
    /// Unexpected internal failure.
    #[error("internal system error: {0}")]
    Internal(String),
}

impl SystemError {
    /// Returns `true` when the user can resolve the issue from the desktop UI or OS settings.
    #[must_use]
    pub const fn is_user_fixable(&self) -> bool {
        matches!(
            self,
            Self::ElevationRequired { .. }
                | Self::InvalidHostEntry(_)
                | Self::HostsIo { .. }
                | Self::HostsVerificationFailed(_)
                | Self::DnsFlushFailed(_)
                | Self::SaveBackupIo { .. }
                | Self::LaunchPrecondition(_)
                | Self::LaunchFailed(_)
                | Self::UpdateCheckFailed(_)
                | Self::UpdateDownloadFailed(_)
                | Self::UpdateChecksumMismatch { .. }
                | Self::UpdateApplyFailed(_)
        )
    }

    /// Returns a concise, secret-free remediation message suitable for UI banners.
    #[must_use]
    pub fn user_summary(&self) -> String {
        match self {
            Self::ElevationRequired { action } => format!(
                "Administrator rights are required to {action}. Relaunch Rivals Revive as Administrator and retry."
            ),
            Self::UpdateChecksumMismatch { .. } => {
                "The downloaded update failed SHA-256 integrity verification and was discarded."
                    .to_owned()
            }
            Self::InvalidHostEntry(msg)
            | Self::HostsVerificationFailed(msg)
            | Self::ProcessSnapshot(msg)
            | Self::SingleInstance(msg)
            | Self::LaunchPrecondition(msg)
            | Self::LaunchFailed(msg)
            | Self::PrivilegeCheck(msg)
            | Self::UpdateCheckFailed(msg)
            | Self::UpdateDownloadFailed(msg)
            | Self::UpdateApplyFailed(msg)
            | Self::UnsupportedPlatform(msg)
            | Self::Internal(msg) => msg.clone(),
            Self::HostsIo { path, source } => {
                if source.kind() == std::io::ErrorKind::PermissionDenied {
                    format!(
                        "Permission denied accessing '{}'. Run Rivals Revive as Administrator or check whether security software locks the hosts file.",
                        path.display()
                    )
                } else {
                    format!("Could not update '{}': {source}.", path.display())
                }
            }
            Self::SaveBackupIo { path, source } => {
                format!("Could not back up saves at '{}': {source}.", path.display())
            }
            Self::DnsFlushFailed(msg) => format!("Failed to flush DNS cache: {msg}"),
            Self::FirewallCom(msg) => format!("Windows Defender Firewall error: {msg}"),
        }
    }
}
