//! Encrypted client <-> host control RPC wire contracts exchanged over `iroh`
//! (`TunnelChannel::ControlRpc`).
//!
//! Pure `serde` types so they remain identical across Windows, Linux, and WASM.

use core::fmt;
use serde::{Deserialize, Serialize};

use crate::PROTOCOL_VERSION;
use crate::error::ValidationError;
use crate::validation::sanitize_player_name;

/// Hard upper bound for one framed control RPC JSON payload (`256 KiB`).
pub const MAX_CONTROL_RPC_BYTES: usize = 256 * 1024;
/// Maximum number of DLC identifiers accepted in a single client handshake.
pub const MAX_HANDSHAKE_DLCS: usize = 64;
/// Maximum length in bytes of a single DLC identifier string.
pub const MAX_DLC_ID_LEN: usize = 64;

/// One-shot session routing preference sent from the in-app session browser
/// before launching `NFS14.exe`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireSessionPreference {
    /// Join the first available public session, or create one if none are joinable.
    #[default]
    Auto,
    /// Join the specific active public session identified by `gid`.
    JoinSession {
        /// Target `Blaze` game identifier (`GID`).
        gid: i64,
    },
    /// Always open a brand-new public `AllDrive` session.
    CreateNewPublic,
    /// Always open a brand-new private `AllDrive` session.
    CreateNewPrivate,
}

/// Summary of one player currently connected to a server (either waiting in the
/// pre-game lobby over `iroh` or actively seated inside an `AllDrive` session).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireOnlinePlayer {
    /// Logical `iroh` mesh peer slot (`0` if connected locally without a tunnel).
    pub peer_slot: u16,
    /// Primary `Blaze` UID once authenticated in-game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<i64>,
    /// Display name.
    pub display_name: String,
    /// `true` once `NFS14.exe` completed `Blaze` login on this server.
    pub in_game: bool,
    /// Active `AllDrive` session `GID`, if seated in a session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_gid: Option<i64>,
}

/// Summary of one player seated inside an active `AllDrive` session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireSessionPlayer {
    /// Primary `Blaze` UID.
    pub uid: i64,
    /// Display name.
    pub display_name: String,
    /// Seat index (`0..6`).
    pub slot: usize,
    /// `true` when this player is currently the session host.
    pub is_host: bool,
}

/// Public session snapshot transmitted to the in-app session browser.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireSessionSummary {
    /// Unique `Blaze` game identifier (`GID`).
    pub gid: i64,
    /// Display name of the session.
    pub name: String,
    /// `true` when visible and joinable via the public session browser.
    pub is_public: bool,
    /// Current host `Blaze` UID.
    pub host_uid: i64,
    /// Current host display name.
    pub host_name: String,
    /// Seated players ordered by slot index.
    pub players: Vec<WireSessionPlayer>,
    /// Number of seated players (`0..=6`).
    pub player_count: usize,
    /// Maximum players allowed in this session (`1..=6`).
    pub max_players: usize,
    /// `true` once the session has undergone host migration.
    pub migrated: bool,
    /// `true` when a new player can join this session right now.
    pub joinable: bool,
    /// Private session password disclosed strictly to the current session host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_password: Option<String>,
}

impl fmt::Debug for WireSessionSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireSessionSummary")
            .field("gid", &self.gid)
            .field("name", &self.name)
            .field("is_public", &self.is_public)
            .field("host_uid", &self.host_uid)
            .field("host_name", &self.host_name)
            .field("players", &self.players)
            .field("player_count", &self.player_count)
            .field("max_players", &self.max_players)
            .field("migrated", &self.migrated)
            .field("joinable", &self.joinable)
            .field(
                "host_password",
                &self.host_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Initial authenticated identity payload sent by a client right after the `iroh`
/// TLS 1.3 handshake completes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHandshakePayload {
    /// Client wire protocol version (must match [`PROTOCOL_VERSION`]).
    pub protocol_version: u32,
    /// Optional EA Account identifier used by the host for persistent bans.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ea_account_id: Option<String>,
    /// Optional career save / `PersonaId` identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persona_id: Option<i64>,
    /// Custom or default player display name.
    pub display_name: String,
    /// Optional base64-encoded JPEG avatar bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_base64: Option<String>,
    /// When `true` (and `avatar_base64` is absent), clears any stale avatar stored on the host.
    #[serde(default, skip_serializing_if = "is_false")]
    pub remove_avatar: bool,
    /// List of official DLC identifiers installed locally on the client.
    #[serde(default)]
    pub installed_dlcs: Vec<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

impl fmt::Debug for ClientHandshakePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHandshakePayload")
            .field("protocol_version", &self.protocol_version)
            .field("ea_account_id", &self.ea_account_id)
            .field("persona_id", &self.persona_id)
            .field("display_name", &self.display_name)
            .field(
                "avatar_base64_len",
                &self.avatar_base64.as_ref().map(String::len),
            )
            .field("remove_avatar", &self.remove_avatar)
            .field("installed_dlcs", &self.installed_dlcs)
            .finish()
    }
}

impl ClientHandshakePayload {
    /// Validates protocol version, player display name, and DLC list bounds.
    ///
    /// # Errors
    ///
    /// Returns the first failing [`ValidationError`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ValidationError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                got: self.protocol_version,
            });
        }
        let _ = sanitize_player_name(&self.display_name)?;
        if self.installed_dlcs.len() > MAX_HANDSHAKE_DLCS {
            return Err(ValidationError::InvalidServerName);
        }
        if self.installed_dlcs.iter().any(|id| {
            let trimmed = id.trim();
            trimmed.is_empty() || trimmed.len() > MAX_DLC_ID_LEN
        }) {
            return Err(ValidationError::InvalidServerName);
        }
        Ok(())
    }
}

/// Request sent by a client over `TunnelChannel::ControlRpc`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Authenticated identity and capability exchange before launching the game.
    Handshake(ClientHandshakePayload),
    /// Requests the current list of active `AllDrive` sessions.
    ListSessions,
    /// Registers a one-shot session routing preference for the upcoming game launch.
    SetJoinPreference {
        /// Optional `PersonaId` / UID target (falls back to the peer's handshake identity).
        #[serde(skip_serializing_if = "Option::is_none")]
        persona_id: Option<i64>,
        /// Desired routing behavior on the next `startMatchmaking` call.
        preference: WireSessionPreference,
        /// Optional custom display name when creating a new public or private session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_name: Option<String>,
        /// Password when creating or joining a private session (never logged in plaintext).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_password: Option<String>,
    },
    /// Replaces or removes the player's avatar on the host (`avatar_base64: None` deletes it).
    UpdateAvatar {
        /// Optional `PersonaId` / UID target (falls back to the peer's handshake identity).
        #[serde(skip_serializing_if = "Option::is_none")]
        persona_id: Option<i64>,
        /// Optional base64-encoded JPEG avatar bytes; `None` removes the stored avatar.
        #[serde(skip_serializing_if = "Option::is_none")]
        avatar_base64: Option<String>,
    },
    /// Updates the password of a private session (allowed strictly for the current host).
    UpdateSessionPassword {
        /// Target private session identifier (`GID`).
        gid: i64,
        /// Optional `PersonaId` / UID target (falls back to the peer's handshake identity).
        #[serde(skip_serializing_if = "Option::is_none")]
        persona_id: Option<i64>,
        /// Replacement password (never logged in plaintext).
        new_password: String,
    },
}

impl fmt::Debug for ControlRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake(payload) => f.debug_tuple("Handshake").field(payload).finish(),
            Self::ListSessions => f.write_str("ListSessions"),
            Self::SetJoinPreference {
                persona_id,
                preference,
                session_name,
                session_password,
            } => f
                .debug_struct("SetJoinPreference")
                .field("persona_id", persona_id)
                .field("preference", preference)
                .field("session_name", session_name)
                .field(
                    "session_password",
                    &session_password.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            Self::UpdateAvatar {
                persona_id,
                avatar_base64,
            } => f
                .debug_struct("UpdateAvatar")
                .field("persona_id", persona_id)
                .field("avatar_base64_len", &avatar_base64.as_ref().map(String::len))
                .finish(),
            Self::UpdateSessionPassword {
                gid,
                persona_id,
                new_password,
            } => f
                .debug_struct("UpdateSessionPassword")
                .field("gid", gid)
                .field("persona_id", persona_id)
                .field("new_password", &(!new_password.is_empty()).then_some("[REDACTED]"))
                .finish(),
        }
    }
}

/// Response emitted by the host over `TunnelChannel::ControlRpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    /// Client passed ban/capacity/protocol checks and may start the loopback bridge.
    HandshakeAllowed {
        /// Hosted server display name.
        server_name: String,
        /// Optional assigned UID / echoed `PersonaId`.
        #[serde(skip_serializing_if = "Option::is_none")]
        assigned_uid: Option<i64>,
        /// Logical mesh peer slot assigned by the host (`1..=65_534`).
        peer_slot: u16,
        /// Current online player count across the server.
        online_players: u16,
        /// Configured server player limit (`0` = unlimited).
        max_players: u16,
        /// Number of active `AllDrive` sessions.
        active_sessions: u16,
        /// Currently connected players on the server (lobby and in-game).
        #[serde(default)]
        players: Vec<WireOnlinePlayer>,
        /// Currently visible public sessions for the in-app session browser.
        sessions: Vec<WireSessionSummary>,
        /// Whether the optional uploaded avatar was validated and accepted.
        avatar_accepted: bool,
    },
    /// Client EA account or `PersonaId` is banned on this server.
    Banned {
        /// Matched EA account identifier.
        ea_account_id: String,
        /// Optional moderation reason supplied by the host.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Server reached its finite maximum player limit.
    ServerFull {
        /// Current online player count.
        current: u16,
        /// Finite maximum player cap.
        max: u16,
    },
    /// Client and host disagree on the wire protocol version.
    ProtocolMismatch {
        /// Expected version served by the host.
        expected: u32,
        /// Version advertised by the client.
        got: u32,
    },
    /// Current public sessions snapshot for the in-app session browser.
    SessionsList {
        /// Current online player count across the server.
        online_players: u16,
        /// Configured server player limit (`0` = unlimited).
        max_players: u16,
        /// Number of active `AllDrive` sessions.
        active_sessions: u16,
        /// Currently connected players on the server (lobby and in-game).
        #[serde(default)]
        players: Vec<WireOnlinePlayer>,
        /// Public session summaries.
        sessions: Vec<WireSessionSummary>,
    },
    /// Acknowledgement for [`ControlRequest::SetJoinPreference`].
    JoinPreferenceAck {
        /// `true` when the preference was recorded against a known player identity.
        ok: bool,
        /// Echoed preference value.
        preference: WireSessionPreference,
    },
    /// Acknowledgement for [`ControlRequest::UpdateAvatar`].
    AvatarUpdated {
        /// `true` when the target player identity was resolved and updated.
        ok: bool,
        /// `true` when an avatar is now stored for this player on the host.
        has_avatar: bool,
    },
    /// Acknowledgement for [`ControlRequest::UpdateSessionPassword`].
    SessionPasswordUpdated {
        /// Target private session identifier (`GID`).
        gid: i64,
        /// `true` when the password was rotated successfully.
        ok: bool,
    },
    /// Generic malformed/rejected control request error.
    Error {
        /// Diagnostic message (safe for UI display).
        message: String,
    },
}
