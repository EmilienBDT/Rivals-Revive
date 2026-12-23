//! Server lifecycle errors classified as user-fixable (actionable from the UI)
//! versus internal software errors.

use std::fmt;

use thiserror::Error;

/// Transport protocol associated with a local listener port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortProtocol {
    /// `TCP` listener.
    Tcp,
    /// `UDP` socket.
    Udp,
}

impl fmt::Display for PortProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
        }
    }
}

/// Best-effort identification of the process occupying a conflicting local port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBlocker {
    /// Process identifier (`PID`).
    pub pid: u32,
    /// Executable/process name when resolvable without elevated privileges.
    pub process_name: Option<String>,
}

impl fmt::Display for PortBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.process_name {
            Some(name) => write!(f, "{name} (PID {})", self.pid),
            None => write!(f, "PID {}", self.pid),
        }
    }
}

/// Suggested user action exposed to the UI or CLI operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserRemediation {
    /// Another running process owns the required local port.
    CloseConflictingProcess {
        /// Conflicting port number.
        port: u16,
        /// Transport protocol (`TCP` or `UDP`).
        protocol: PortProtocol,
        /// Blocking process details, if resolved.
        blocker: Option<PortBlocker>,
    },
    /// Firewall or OS policy likely blocked binding or outbound relay access.
    AllowFirewall,
    /// Internet connectivity or Worker directory endpoint is unavailable.
    CheckNetworkConnection,
    /// CLI flag, environment variable, or server form input is invalid.
    CheckConfiguration,
    /// Internal defect requiring a redacted bug report.
    None,
}

/// Actionability classification guiding how errors are displayed to end users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorActionability {
    /// Error that the operator can resolve directly without modifying code.
    UserFixable {
        /// Structured remediation action for UI controls.
        remediation: UserRemediation,
        /// Plain-English explanation safe to show to users.
        hint: String,
    },
    /// Unexpected internal software error.
    InternalSoftware,
}

/// Errors produced by `rr-server` during startup, Worker sync, or shutdown.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Required local port is already bound by another process.
    #[error("local {protocol} port {port} is already in use")]
    PortInUse {
        /// Conflicting port number.
        port: u16,
        /// Transport protocol.
        protocol: PortProtocol,
        /// Optional resolved blocking process info.
        blocker: Option<PortBlocker>,
    },
    /// Server has reached its configured finite maximum player capacity.
    #[error("server is full ({current}/{max} players)")]
    ServerFull {
        /// Current online player count.
        current: u16,
        /// Configured finite server capacity (`max > 0`).
        max: u16,
    },
    /// Connecting or authenticating client matches a persistent EA Account ban entry.
    #[error("player is banned from this server (EA ID: {ea_account_id})")]
    PlayerBanned {
        /// Matched banned EA Account ID.
        ea_account_id: String,
        /// Optional moderation reason stored with the ban record.
        reason: Option<String>,
    },
    /// Invalid server or CLI configuration.
    #[error("invalid server configuration: {0}")]
    InvalidConfig(String),
    /// Generating or loading the `OTG3` `TLS 1.1` certificate failed.
    #[error("TLS certificate initialization failed: {0}")]
    CertificateInit(String),
    /// Binding or connecting the `iroh` P2P/DERP endpoint failed.
    #[error("iroh network initialization failed: {0}")]
    NetworkInit(String),
    /// Binding one of the local protocol listeners failed.
    #[error("failed to bind local {protocol} listener on port {port}: {detail}")]
    ListenerBind {
        /// Target port number.
        port: u16,
        /// Transport protocol.
        protocol: PortProtocol,
        /// Underlying OS error description.
        detail: String,
    },
    /// Registering with the Cloudflare Worker directory failed.
    #[error("worker directory registration failed: {0}")]
    WorkerRegistration(String),
    /// Generic filesystem or socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Unexpected internal software error.
    #[error("internal server error: {0}")]
    Internal(String),
}

impl ServerError {
    /// Classifies this error as user-fixable (with remediation) or internal software.
    #[must_use]
    pub fn actionability(&self) -> ErrorActionability {
        match self {
            Self::PortInUse {
                port,
                protocol,
                blocker,
            } => {
                let hint = blocker.as_ref().map_or_else(
                    || {
                        format!(
                            "Port {port}/{protocol} is already in use. Close the conflicting application and retry."
                        )
                    },
                    |b| {
                        format!(
                            "Port {port}/{protocol} is occupied by {b}. Close that process and retry."
                        )
                    },
                );
                ErrorActionability::UserFixable {
                    remediation: UserRemediation::CloseConflictingProcess {
                        port: *port,
                        protocol: *protocol,
                        blocker: blocker.clone(),
                    },
                    hint,
                }
            }
            Self::ServerFull { current, max } => ErrorActionability::UserFixable {
                remediation: UserRemediation::CheckConfiguration,
                hint: format!(
                    "The server is full ({current}/{max} players). Wait for a slot to open or raise max_players (0 = unlimited)."
                ),
            },
            Self::PlayerBanned {
                ea_account_id,
                reason,
            } => {
                let hint = reason.as_deref().map_or_else(
                    || {
                        format!(
                            "Blocked / Banned: EA account {ea_account_id} is banned from this server."
                        )
                    },
                    |r| {
                        format!(
                            "Blocked / Banned: EA account {ea_account_id} is banned from this server ({r})."
                        )
                    },
                );
                ErrorActionability::UserFixable {
                    remediation: UserRemediation::CheckConfiguration,
                    hint,
                }
            }
            Self::InvalidConfig(msg) => ErrorActionability::UserFixable {
                remediation: UserRemediation::CheckConfiguration,
                hint: format!("Fix the configuration and retry: {msg}"),
            },
            Self::NetworkInit(msg) => ErrorActionability::UserFixable {
                remediation: UserRemediation::CheckNetworkConnection,
                hint: format!(
                    "Unable to initialize the iroh tunnel ({msg}). Check your internet connection and firewall settings."
                ),
            },
            Self::WorkerRegistration(msg) => ErrorActionability::UserFixable {
                remediation: UserRemediation::CheckNetworkConnection,
                hint: format!(
                    "Unable to reach the online directory ({msg}). Check your connection or switch to a Private server."
                ),
            },
            Self::ListenerBind {
                port,
                protocol,
                detail,
            } => {
                let lowered = detail.to_ascii_lowercase();
                if lowered.contains("permission") || lowered.contains("access") {
                    ErrorActionability::UserFixable {
                        remediation: UserRemediation::AllowFirewall,
                        hint: format!(
                            "Permission denied binding {port}/{protocol}. Allow Rivals Revive in your firewall or pick an unprivileged port."
                        ),
                    }
                } else {
                    ErrorActionability::InternalSoftware
                }
            }
            Self::CertificateInit(_) | Self::Io(_) | Self::Internal(_) => {
                ErrorActionability::InternalSoftware
            }
        }
    }

    /// Returns `true` when the error can be resolved by the user directly.
    #[must_use]
    pub fn is_user_fixable(&self) -> bool {
        matches!(self.actionability(), ErrorActionability::UserFixable { .. })
    }

    /// Formats a user-safe summary including the remediation hint when available.
    #[must_use]
    pub fn user_summary(&self) -> String {
        match self.actionability() {
            ErrorActionability::UserFixable { hint, .. } => hint,
            ErrorActionability::InternalSoftware => format!("{self}"),
        }
    }
}
