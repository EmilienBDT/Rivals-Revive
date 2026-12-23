//! API and input validation error types shared between the desktop app and Worker.

use core::fmt;
use serde::{Deserialize, Serialize};

/// Stable machine-readable error codes returned by the Cloudflare Worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    /// Request payload failed validation or could not be parsed.
    InvalidRequest,
    /// Host token or authentication header is missing or invalid.
    Unauthorized,
    /// Provided private server password did not match.
    InvalidPassword,
    /// Client EA account is banned from the target server.
    Banned,
    /// Target server has reached its maximum player capacity.
    ServerFull,
    /// Requested server does not exist or its directory entry expired.
    ServerNotFound,
    /// An active server already holds the requested name.
    ServerNameTaken,
    /// Client and server/Worker disagree on the protocol version.
    ProtocolMismatch,
    /// Caller exceeded the allowed request rate.
    RateLimited,
    /// Unexpected internal error on the Worker side.
    InternalError,
}

/// JSON error payload returned by the Worker on non-2xx responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Machine-readable error category.
    pub code: ApiErrorCode,
    /// Human-readable diagnostic message (safe to display; never contains secrets).
    pub message: String,
    /// Optional delay in seconds before retrying a rate-limited request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl ApiError {
    /// Builds a new [`ApiError`] without a retry hint.
    #[must_use]
    pub fn new(code: ApiErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Builds a [`ApiErrorCode::RateLimited`] error with a `retry_after_secs` hint.
    #[must_use]
    pub fn rate_limited(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self {
            code: ApiErrorCode::RateLimited,
            message: message.into(),
            retry_after_secs: Some(retry_after_secs),
        }
    }
}

/// Input validation failures detected before sending or storing API payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// Server name is too short, too long, or contains non-printable/non-ASCII characters.
    InvalidServerName,
    /// Requested `max_players` falls outside `0..=65_535`.
    InvalidMaxPlayers {
        /// The rejected capacity value.
        value: u16,
    },
    /// Password is too short, too long, blank, or contains control characters.
    InvalidPassword,
    /// Public servers must not specify a password.
    UnexpectedPasswordForPublicServer,
    /// Private servers require a password.
    MissingPasswordForPrivateServer,
    /// `iroh` endpoint identifier is not a 64-character hex string.
    InvalidEndpointId,
    /// Relay URL must be a valid `https://` URL within length bounds.
    InvalidRelayUrl,
    /// ALPN string does not match the expected protocol identifier.
    InvalidAlpn,
    /// Player name is empty after ASCII folding and trimming.
    InvalidPlayerName,
    /// Current player count exceeds the declared maximum capacity.
    CurrentPlayersExceedsMax {
        /// Reported online player count.
        current: u16,
        /// Declared maximum capacity.
        max: u16,
    },
    /// Protocol version does not match [`crate::PROTOCOL_VERSION`].
    UnsupportedProtocolVersion {
        /// Expected version compiled into this build.
        expected: u32,
        /// Received version from payload.
        got: u32,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidServerName => write!(
                f,
                "server name must be 3..=48 printable ASCII characters after trimming"
            ),
            Self::InvalidMaxPlayers { value } => {
                write!(
                    f,
                    "max_players ({value}) must be 0 (unlimited) or between 1 and {}",
                    crate::MAX_CONFIGURABLE_SERVER_PLAYERS
                )
            }
            Self::InvalidPassword => write!(
                f,
                "password must be 4..=128 non-control characters and not blank"
            ),
            Self::UnexpectedPasswordForPublicServer => {
                write!(f, "public servers must not include a password")
            }
            Self::MissingPasswordForPrivateServer => {
                write!(f, "private servers require a password")
            }
            Self::InvalidEndpointId => {
                write!(
                    f,
                    "iroh endpoint_id must be 64 ASCII hexadecimal characters"
                )
            }
            Self::InvalidRelayUrl => {
                write!(
                    f,
                    "relay_url must be an https:// URL (9..=256 chars) without whitespace"
                )
            }
            Self::InvalidAlpn => write!(f, "endpoint ALPN must match {}", crate::IROH_ALPN_STR),
            Self::InvalidPlayerName => {
                write!(f, "player name is empty after ASCII sanitization")
            }
            Self::CurrentPlayersExceedsMax { current, max } => {
                write!(f, "current_players ({current}) exceeds max_players ({max})")
            }
            Self::UnsupportedProtocolVersion { expected, got } => {
                write!(
                    f,
                    "unsupported protocol version {got} (expected {expected})"
                )
            }
        }
    }
}

impl core::error::Error for ValidationError {}
