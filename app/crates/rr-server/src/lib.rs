//! Rivals Revive game server library (cross-platform Windows / Linux).
//!
//! Embedded by `rr-app` for local hosting on Windows and executed via the
//! headless `rr-server` binary on Linux (official public server with
//! `--relay-only` to hide the host's public IP).

#![forbid(unsafe_code)]

pub mod cli;
pub mod control;
pub mod error;
pub mod lifecycle;
pub mod lobby;
pub mod moderation;
pub mod ports;
pub mod runtime;
pub mod telemetry;
pub mod worker_sync;

pub use cli::{CliAction, HEADLESS_USAGE, HeadlessCliArgs};
pub use control::{
    IROH_CLOSE_CODE_PROTOCOL_MISMATCH, IROH_CLOSE_CODE_SERVER_FULL, LobbyCountersCallback,
    build_control_rpc_handler, build_control_rpc_handler_with_counters, session_summary_to_wire,
    wire_pref_to_protocol,
};
pub use error::{ErrorActionability, PortBlocker, PortProtocol, ServerError, UserRemediation};
pub use lifecycle::{LifecycleSnapshot, ShutdownToken, StartupPhase};
pub use lobby::{
    ConnectedPlayerInfo, DEFAULT_SERVER_MAX_PLAYERS, HandshakeAdmission, KnownPlayerProfile,
    LobbyConfig, LobbyDispatchOutcome, LobbyManager, LobbyProfileStore, LobbySnapshot,
    MAX_AVATAR_BYTES, PeerRouteMode, PlayerPeerMetadata, PreBlazeHandshakeInput,
    SESSION_MAX_PLAYERS, SessionPlayerSummary, SessionSummary,
};
pub use moderation::{
    AdmissionDecision, BANLIST_AEAD_CONTEXT, BanList, BanRecord, IROH_CLOSE_CODE_BANNED,
    IROH_CLOSE_CODE_KICKED, MAX_MODERATION_HISTORY, ModerationActionResult, ModerationEvent,
};
pub use ports::{
    BoundServerAddrs, ServerPorts, check_ports_available, identify_port_blocker,
    parse_linux_ss_blocker, parse_windows_netstat_pid, parse_windows_tasklist_name,
};
pub use runtime::{GameServerConfig, GameServerHandle};
pub use telemetry::{
    ActivityEvent, DEFAULT_ACTIVITY_CAPACITY, DEFAULT_CONSOLE_CAPACITY, ServerStatusBadge,
    ServerTelemetry, ServerTelemetrySnapshot, format_uptime,
};
pub use worker_sync::{
    HealthCallback, StatsProvider, WorkerHeartbeatConfig, WorkerRegistrationHandle,
    WorkerSyncClient, WorkerSyncMode, spawn_heartbeat_loop, spawn_heartbeat_loop_with_health,
    spawn_heartbeat_loop_with_stats,
};

/// Returns a short identity banner describing this server build.
#[must_use]
pub fn banner() -> String {
    format!(
        "{} server v{} (protocol v{}, {})",
        rr_core::APP_NAME,
        rr_core::APP_VERSION,
        rr_api_types::PROTOCOL_VERSION,
        rr_core::APP_LICENSE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_includes_version_and_protocol() {
        let text = banner();
        assert!(text.contains(rr_core::APP_NAME));
        assert!(text.contains(rr_core::APP_VERSION));
        assert!(text.contains("protocol v1"));
    }
}
