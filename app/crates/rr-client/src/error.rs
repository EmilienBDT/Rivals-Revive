//! Typed client errors with safe user-facing summaries and remediation hints.

use rr_api_types::ValidationError;
use rr_network::NetworkError;
use thiserror::Error;

/// Error returned by Worker directory HTTP calls and encrypted host handshakes.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Invalid client configuration (such as non-HTTPS URL for a non-loopback host).
    #[error("invalid client configuration: {0}")]
    InvalidConfig(String),
    /// Request or identity field failed local validation before hitting the network.
    #[error("validation error: {0}")]
    Validation(#[from] ValidationError),
    /// Private server password was rejected by the Worker directory.
    #[error("invalid password for private server")]
    InvalidPassword,
    /// Host rejected the client because its EA account or `PersonaId` is banned.
    #[error("banned from server (EA account: {ea_account_id})")]
    Banned {
        /// Matched EA account identifier.
        ea_account_id: String,
        /// Optional moderation reason provided by the host.
        reason: Option<String>,
    },
    /// Target server reached its finite player capacity (`max > 0`).
    #[error("server is full ({current}/{max})")]
    ServerFull {
        /// Current online player count.
        current: u16,
        /// Finite maximum player limit.
        max: u16,
    },
    /// Requested server was not found or expired from the directory.
    #[error("server not found: {0}")]
    ServerNotFound(String),
    /// An active server already occupies the requested name.
    #[error("server name already in use: {0}")]
    ServerNameTaken(String),
    /// Client and Worker/host disagree on the wire protocol version.
    #[error("protocol mismatch (expected v{expected}, got v{got})")]
    ProtocolMismatch {
        /// Expected version reported by the remote endpoint.
        expected: u32,
        /// Version advertised by this client.
        got: u32,
    },
    /// Caller exceeded the Worker's rate limit.
    #[error("rate limited (retry in {retry_after_secs}s): {message}")]
    RateLimited {
        /// Suggested backoff duration in seconds.
        retry_after_secs: u64,
        /// Safe diagnostic message from the Worker.
        message: String,
    },
    /// Missing or invalid host bearer token.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// Unexpected non-2xx HTTP response returned by the Worker.
    #[error("worker HTTP {status}: {message}")]
    WorkerHttp {
        /// HTTP status code.
        status: u16,
        /// Safe error message extracted from the response body.
        message: String,
    },
    /// HTTPS transport, timeout, or JSON decoding failure.
    #[error("transport error: {0}")]
    Transport(String),
    /// Underlying `iroh` QUIC or local loopback bridge failure.
    #[error("network error: {0}")]
    Network(#[from] NetworkError),
    /// Control-plane handshake with the host failed or returned an unexpected reply.
    #[error("handshake failed: {0}")]
    Handshake(String),
    /// Attempted to issue a control RPC after the host session was closed.
    #[error("not connected to a host server")]
    Disconnected,
    /// Internal unexpected software error.
    #[error("internal error: {0}")]
    Internal(String),
}

impl ClientError {
    /// Returns `true` when the user can typically resolve the issue directly from the UI
    /// (wrong password, server full, network check, update required, etc.).
    #[must_use]
    pub const fn is_user_fixable(&self) -> bool {
        matches!(
            self,
            Self::InvalidConfig(_)
                | Self::Validation(_)
                | Self::InvalidPassword
                | Self::ServerFull { .. }
                | Self::ServerNotFound(_)
                | Self::ServerNameTaken(_)
                | Self::ProtocolMismatch { .. }
                | Self::RateLimited { .. }
                | Self::Transport(_)
                | Self::Network(_)
        )
    }

    /// Returns a concise, secret-free message suitable for UI status banners.
    #[must_use]
    pub fn user_summary(&self) -> String {
        match self {
            Self::InvalidPassword => {
                "Incorrect password. Please double-check and try again.".to_owned()
            }
            Self::Banned { reason, .. } => match reason {
                Some(text) if !text.trim().is_empty() => {
                    format!("You are banned from this server ({text}).")
                }
                _ => "You are banned from this server.".to_owned(),
            },
            Self::ServerFull { current, max } => {
                format!("Server is full ({current}/{max} players).")
            }
            Self::ServerNotFound(_) => {
                "Server not found or no longer online. Try refreshing the list.".to_owned()
            }
            Self::ServerNameTaken(_) => {
                "That server name is already taken by another active host.".to_owned()
            }
            Self::ProtocolMismatch { expected, got } => {
                format!(
                    "Version mismatch (server expects protocol v{expected}, this client uses v{got}). Please check for updates."
                )
            }
            Self::RateLimited {
                retry_after_secs, ..
            } => {
                format!("Too many attempts. Please wait {retry_after_secs}s and retry.")
            }
            Self::Unauthorized(_) => {
                "Host authorization failed. Restart the hosted server to obtain a fresh token."
                    .to_owned()
            }
            Self::InvalidConfig(msg)
            | Self::WorkerHttp { message: msg, .. }
            | Self::Transport(msg)
            | Self::Handshake(msg)
            | Self::Internal(msg) => msg.clone(),
            Self::Validation(err) => err.to_string(),
            Self::Network(err) => err.to_string(),
            Self::Disconnected => "Disconnected from the server.".to_owned(),
        }
    }
}
