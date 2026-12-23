//! Multi-session `AllDrive` lobby manager and atomic local profile/avatar persistence.

pub mod manager;
pub mod store;

pub use manager::{
    ConnectedPlayerInfo, DEFAULT_SERVER_MAX_PLAYERS, LobbyConfig, LobbyDispatchOutcome,
    LobbyManager, LobbySnapshot, PeerRouteMode, PlayerPeerMetadata, SESSION_MAX_PLAYERS,
    SessionPlayerSummary, SessionSummary,
};
pub use store::{KnownPlayerProfile, LobbyProfileStore, MAX_AVATAR_BYTES};
