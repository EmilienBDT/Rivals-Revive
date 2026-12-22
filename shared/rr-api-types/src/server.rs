//! Directory REST API data transfer objects shared between app and Worker.

use core::fmt;
use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::validation::{
    validate_iroh_endpoint_id, validate_max_players, validate_password, validate_relay_url,
    validate_server_name,
};
use crate::{API_VERSION, IROH_ALPN_STR, PROTOCOL_VERSION};

const REDACTED: &str = "[REDACTED]";

/// Visibility mode chosen when hosting a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerVisibility {
    /// Listed in the public online directory.
    Public,
    /// Hidden from the public listing; requires exact server name and password.
    Private,
}

/// Live availability status reported for a server entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerStatus {
    /// Accepting new players.
    Online,
    /// Running but at maximum player capacity.
    Full,
    /// Temporarily unavailable for maintenance.
    Maintenance,
    /// Offline or expired.
    Offline,
}

/// Addressing metadata required for a client to dial a host via `iroh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrohEndpointInfo {
    /// Hex-encoded 32-byte `iroh` Ed25519 endpoint identifier.
    pub endpoint_id: String,
    /// Optional custom DERP relay URL used to reach this endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// When `true`, direct IP addresses are suppressed (used by official public server nodes).
    pub relay_only: bool,
    /// Negotiated ALPN protocol string (expected [`IROH_ALPN_STR`]).
    pub alpn: String,
}

impl IrohEndpointInfo {
    /// Validates the endpoint identifier, optional relay URL, and ALPN tag.
    ///
    /// # Errors
    /// Returns the first failing [`ValidationError`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_iroh_endpoint_id(&self.endpoint_id)?;
        if let Some(url) = &self.relay_url {
            validate_relay_url(url)?;
        }
        if self.alpn != IROH_ALPN_STR {
            return Err(ValidationError::InvalidAlpn);
        }
        Ok(())
    }
}

/// Directory entry representing a listed server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEntry {
    /// Unique server identifier assigned by the Worker directory.
    pub id: String,
    /// Display name chosen by the host.
    pub name: String,
    /// Server visibility (`public` or `private`).
    pub visibility: ServerVisibility,
    /// `true` for official servers operated by Rivals Revive.
    pub official: bool,
    /// Current number of connected players (host included when playing).
    pub current_players: u8,
    /// Maximum number of allowed players (`1..=12`).
    pub max_players: u8,
    /// Current server status.
    pub status: ServerStatus,
    /// `iroh` connection details for joining this server.
    pub endpoint: IrohEndpointInfo,
    /// Wire protocol version served by this host.
    pub protocol_version: u32,
    /// Unix timestamp (seconds) of the last accepted heartbeat.
    pub updated_at_unix: u64,
}

impl ServerEntry {
    /// Validates key invariants of a directory entry.
    ///
    /// # Errors
    /// Returns a [`ValidationError`] if any field violates directory bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_server_name(&self.name)?;
        validate_max_players(self.max_players)?;
        if self.current_players > self.max_players {
            return Err(ValidationError::CurrentPlayersExceedsMax {
                current: self.current_players,
                max: self.max_players,
            });
        }
        self.endpoint.validate()?;
        Ok(())
    }
}

/// Response payload for `GET /api/v1/servers/public`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicServersResponse {
    /// Currently active public servers (never includes private servers).
    pub servers: Vec<ServerEntry>,
    /// Worker clock timestamp (Unix seconds) when the snapshot was generated.
    pub server_time_unix: u64,
}

/// Request payload for `POST /api/v1/servers`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterServerRequest {
    /// Desired server display name.
    pub name: String,
    /// Public listing or password-protected private server.
    pub visibility: ServerVisibility,
    /// Maximum player capacity (`1..=12`).
    pub max_players: u8,
    /// Plaintext password sent over HTTPS only for [`ServerVisibility::Private`] servers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Host `iroh` endpoint addressing metadata.
    pub endpoint: IrohEndpointInfo,
    /// Host wire protocol version (must match [`PROTOCOL_VERSION`]).
    pub protocol_version: u32,
}

impl fmt::Debug for RegisterServerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterServerRequest")
            .field("name", &self.name)
            .field("visibility", &self.visibility)
            .field("max_players", &self.max_players)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("endpoint", &self.endpoint)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

impl RegisterServerRequest {
    /// Validates visibility/password consistency, bounds, endpoint info, and protocol version.
    ///
    /// # Errors
    /// Returns the first failing [`ValidationError`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ValidationError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                got: self.protocol_version,
            });
        }
        validate_server_name(&self.name)?;
        validate_max_players(self.max_players)?;
        match (self.visibility, &self.password) {
            (ServerVisibility::Public, Some(_)) => {
                return Err(ValidationError::UnexpectedPasswordForPublicServer);
            }
            (ServerVisibility::Private, None) => {
                return Err(ValidationError::MissingPasswordForPrivateServer);
            }
            (ServerVisibility::Private, Some(pwd)) => validate_password(pwd)?,
            (ServerVisibility::Public, None) => {}
        }
        self.endpoint.validate()?;
        Ok(())
    }
}

/// Response payload for `POST /api/v1/servers`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterServerResponse {
    /// Assigned directory server identifier.
    pub server_id: String,
    /// Signed host bearer token used for heartbeats and shutdown deregistration.
    pub host_token: String,
    /// Recommended interval in seconds between heartbeats (`60` seconds).
    pub heartbeat_interval_secs: u64,
    /// Directory TTL in seconds before expiry if heartbeats stop.
    pub ttl_secs: u64,
}

impl fmt::Debug for RegisterServerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterServerResponse")
            .field("server_id", &self.server_id)
            .field("host_token", &REDACTED)
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

/// Request payload for `POST /api/v1/servers/{id}/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    /// Current number of connected players.
    pub current_players: u8,
    /// Current server status.
    pub status: ServerStatus,
    /// Optional refreshed `iroh` endpoint info if relay URL changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<IrohEndpointInfo>,
}

impl HeartbeatRequest {
    /// Validates the player count bound and optional refreshed endpoint info.
    ///
    /// # Errors
    /// Returns the first failing [`ValidationError`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.current_players > crate::validation::MAX_MAX_PLAYERS {
            return Err(ValidationError::CurrentPlayersExceedsMax {
                current: self.current_players,
                max: crate::validation::MAX_MAX_PLAYERS,
            });
        }
        if let Some(ep) = &self.endpoint {
            ep.validate()?;
        }
        Ok(())
    }
}

/// Response payload for `POST /api/v1/servers/{id}/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Indicates whether the heartbeat was accepted.
    pub ok: bool,
    /// Renewed TTL in seconds until the entry expires.
    pub next_ttl_secs: u64,
}

/// Request payload for `POST /api/v1/servers/private/join`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinPrivateRequest {
    /// Exact name of the private server to join.
    pub server_name: String,
    /// Plaintext password verified over HTTPS against the Worker's salted hash.
    pub password: String,
    /// Client wire protocol version (must match [`PROTOCOL_VERSION`]).
    pub protocol_version: u32,
}

impl fmt::Debug for JoinPrivateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinPrivateRequest")
            .field("server_name", &self.server_name)
            .field("password", &REDACTED)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

impl JoinPrivateRequest {
    /// Validates server name, password format, and protocol version.
    ///
    /// # Errors
    /// Returns the first failing [`ValidationError`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ValidationError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                got: self.protocol_version,
            });
        }
        validate_server_name(&self.server_name)?;
        validate_password(&self.password)?;
        Ok(())
    }
}

/// Response payload returned after successfully resolving a server to join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinResponse {
    /// Unique identifier of the resolved server.
    pub server_id: String,
    /// Display name of the resolved server.
    pub server_name: String,
    /// Visibility mode of the resolved server.
    pub visibility: ServerVisibility,
    /// Current connected player count.
    pub current_players: u8,
    /// Maximum allowed player count.
    pub max_players: u8,
    /// `iroh` endpoint info to dial directly (or via DERP relay when `relay_only` is set).
    pub endpoint: IrohEndpointInfo,
    /// Server wire protocol version.
    pub protocol_version: u32,
}

/// Response payload for `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Health state string (`"ok"` when operational).
    pub status: String,
    /// REST API version prefix (e.g. `"v1"`).
    pub api_version: String,
    /// Supported wire protocol version.
    pub protocol_version: u32,
}

impl HealthResponse {
    /// Builds a healthy status payload matching the compiled constants.
    #[must_use]
    pub fn ok() -> Self {
        Self {
            status: "ok".to_string(),
            api_version: API_VERSION.to_string(),
            protocol_version: PROTOCOL_VERSION,
        }
    }
}
