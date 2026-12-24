//! Host-side `TunnelChannel::ControlRpc` dispatcher handling encrypted client
//! handshakes, in-app session browser queries, and one-shot `SessionJoinPreference`
//! submissions over `iroh`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rr_api_types::{
    ControlRequest, ControlResponse, PROTOCOL_VERSION, WireSessionPlayer, WireSessionPreference,
    WireSessionSummary,
};
use rr_network::{ControlRpcHandler, ControlRpcOutcome, PeerControlContext, RouteKind};
use rr_protocol::gamemanager::{SessionCreationOptions, SessionJoinPreference};
use tokio::sync::Mutex;

use crate::lobby::{
    HandshakeAdmission, LobbyManager, MAX_AVATAR_BYTES, PeerRouteMode, PreBlazeHandshakeInput,
    SessionSummary,
};
use crate::moderation::IROH_CLOSE_CODE_BANNED;

/// Application close code emitted when a connecting client is rejected because the server is full.
pub const IROH_CLOSE_CODE_SERVER_FULL: u32 = 4002;
/// Application close code emitted when a connecting client advertises an unsupported protocol version.
pub const IROH_CLOSE_CODE_PROTOCOL_MISMATCH: u32 = 4004;

const MAX_AVATAR_BASE64_LEN: usize = (MAX_AVATAR_BYTES * 4) / 3 + 16;

/// Optional callback invoked with updated `(online_players, active_sessions)`
/// after a control RPC mutates lobby state (for example on client handshake).
pub type LobbyCountersCallback = Arc<dyn Fn(u16, u16) + Send + Sync>;

/// Builds the host [`ControlRpcHandler`] bound to `server_name` and the shared [`LobbyManager`].
#[must_use]
pub fn build_control_rpc_handler(
    server_name: String,
    lobby: Arc<Mutex<LobbyManager>>,
) -> ControlRpcHandler {
    build_control_rpc_handler_with_counters(server_name, lobby, None)
}

/// Builds the host [`ControlRpcHandler`] bound to `server_name`, [`LobbyManager`],
/// and an optional callback mirroring live `(online_players, active_sessions)` counts.
#[must_use]
pub fn build_control_rpc_handler_with_counters(
    server_name: String,
    lobby: Arc<Mutex<LobbyManager>>,
    counters_cb: Option<LobbyCountersCallback>,
) -> ControlRpcHandler {
    Arc::new(move |ctx: PeerControlContext, raw_payload: Vec<u8>| {
        let server_name = server_name.clone();
        let lobby = Arc::clone(&lobby);
        let counters_cb = counters_cb.clone();
        Box::pin(async move {
            let req: ControlRequest = match serde_json::from_slice(&raw_payload) {
                Ok(req) => req,
                Err(err) => {
                    return encode_reply(&ControlResponse::Error {
                        message: format!("invalid control RPC payload: {err}"),
                    });
                }
            };
            dispatch_request(&server_name, &lobby, counters_cb.as_ref(), ctx, req).await
        })
    })
}

async fn dispatch_request(
    server_name: &str,
    lobby: &Arc<Mutex<LobbyManager>>,
    counters_cb: Option<&LobbyCountersCallback>,
    ctx: PeerControlContext,
    req: ControlRequest,
) -> ControlRpcOutcome {
    match req {
        ControlRequest::Handshake(payload) => {
            handle_handshake(server_name, lobby, counters_cb, ctx, payload).await
        }
        ControlRequest::ListSessions => handle_list_sessions(lobby, ctx.peer_slot).await,
        ControlRequest::SetJoinPreference {
            persona_id,
            preference,
            session_name,
            session_password,
        } => {
            handle_set_preference(
                lobby,
                ctx.peer_slot,
                persona_id,
                preference,
                session_name,
                session_password,
            )
            .await
        }
        ControlRequest::UpdateAvatar {
            persona_id,
            avatar_base64,
        } => handle_update_avatar(lobby, ctx.peer_slot, persona_id, avatar_base64).await,
        ControlRequest::UpdateSessionPassword {
            gid,
            persona_id,
            new_password,
        } => {
            handle_update_session_password(lobby, ctx.peer_slot, persona_id, gid, new_password)
                .await
        }
    }
}

async fn handle_handshake(
    server_name: &str,
    lobby: &Arc<Mutex<LobbyManager>>,
    counters_cb: Option<&LobbyCountersCallback>,
    ctx: PeerControlContext,
    payload: rr_api_types::ClientHandshakePayload,
) -> ControlRpcOutcome {
    if payload.protocol_version != PROTOCOL_VERSION {
        return encode_reply_and_close(
            &ControlResponse::ProtocolMismatch {
                expected: PROTOCOL_VERSION,
                got: payload.protocol_version,
            },
            IROH_CLOSE_CODE_PROTOCOL_MISMATCH,
            b"PROTOCOL_MISMATCH",
        );
    }
    if let Err(err) = payload.validate() {
        return encode_reply(&ControlResponse::Error {
            message: err.to_string(),
        });
    }

    let avatar_bytes = decode_optional_avatar(payload.avatar_base64.as_deref());
    let input = PreBlazeHandshakeInput {
        ea_account_id: payload.ea_account_id,
        persona_id: payload.persona_id,
        display_name: payload.display_name,
        avatar_bytes,
        remove_avatar: payload.remove_avatar,
        installed_dlcs: payload.installed_dlcs,
        iroh_endpoint_id: ctx.remote_endpoint_id,
        route_mode: route_kind_to_peer_mode(ctx.route_kind),
        peer_slot: ctx.peer_slot,
    };

    let admission = lobby
        .lock()
        .await
        .apply_client_handshake(input, now_unix_secs());
    match admission {
        HandshakeAdmission::Allowed {
            assigned_uid,
            avatar_accepted,
            online_players,
            max_players,
            active_sessions,
            sessions,
            players,
        } => {
            if let Some(cb) = counters_cb {
                cb(online_players, active_sessions);
            }
            encode_reply(&ControlResponse::HandshakeAllowed {
                server_name: server_name.to_owned(),
                assigned_uid,
                peer_slot: ctx.peer_slot,
                online_players,
                max_players,
                active_sessions,
                players,
                sessions: sessions.iter().map(session_summary_to_wire).collect(),
                avatar_accepted,
            })
        }
        HandshakeAdmission::Banned {
            ea_account_id,
            reason,
        } => encode_reply_and_close(
            &ControlResponse::Banned {
                ea_account_id,
                reason,
            },
            IROH_CLOSE_CODE_BANNED,
            b"BANNED",
        ),
        HandshakeAdmission::ServerFull { current, max } => encode_reply_and_close(
            &ControlResponse::ServerFull { current, max },
            IROH_CLOSE_CODE_SERVER_FULL,
            b"SERVER_FULL",
        ),
    }
}

async fn handle_list_sessions(
    lobby: &Arc<Mutex<LobbyManager>>,
    peer_slot: u16,
) -> ControlRpcOutcome {
    let (online_players, max_players, active_sessions, players, sessions) = {
        let mgr = lobby.lock().await;
        (
            mgr.online_count(),
            mgr.server_max_players(),
            mgr.active_session_count(),
            mgr.list_online_players(),
            mgr.list_all_sessions_for_peer(peer_slot),
        )
    };
    encode_reply(&ControlResponse::SessionsList {
        online_players,
        max_players,
        active_sessions,
        players,
        sessions: sessions.iter().map(session_summary_to_wire).collect(),
    })
}

async fn handle_set_preference(
    lobby: &Arc<Mutex<LobbyManager>>,
    peer_slot: u16,
    persona_id: Option<i64>,
    preference: WireSessionPreference,
    session_name: Option<String>,
    session_password: Option<String>,
) -> ControlRpcOutcome {
    let options = SessionCreationOptions {
        session_name,
        session_password,
    };
    let result = lobby
        .lock()
        .await
        .set_join_preference_validated_for_peer(
            peer_slot,
            persona_id,
            wire_pref_to_protocol(preference),
            options,
        );
    match result {
        Ok(ok) => encode_reply(&ControlResponse::JoinPreferenceAck { ok, preference }),
        Err(message) => encode_reply(&ControlResponse::Error { message }),
    }
}

async fn handle_update_session_password(
    lobby: &Arc<Mutex<LobbyManager>>,
    peer_slot: u16,
    persona_id: Option<i64>,
    gid: i64,
    new_password: String,
) -> ControlRpcOutcome {
    let result = lobby
        .lock()
        .await
        .update_private_session_password_for_peer(peer_slot, persona_id, gid, &new_password);
    match result {
        Ok(()) => encode_reply(&ControlResponse::SessionPasswordUpdated { gid, ok: true }),
        Err(message) => encode_reply(&ControlResponse::Error { message }),
    }
}

async fn handle_update_avatar(
    lobby: &Arc<Mutex<LobbyManager>>,
    peer_slot: u16,
    persona_id: Option<i64>,
    avatar_base64: Option<String>,
) -> ControlRpcOutcome {
    let decoded = match avatar_base64 {
        Some(raw) => match decode_optional_avatar(Some(&raw)) {
            Some(bytes) => Some(bytes),
            None => {
                return encode_reply(&ControlResponse::Error {
                    message: "invalid or oversized avatar base64 payload".to_owned(),
                });
            }
        },
        None => None,
    };
    let result = lobby
        .lock()
        .await
        .update_avatar_for_peer(peer_slot, persona_id, decoded);
    match result {
        Ok((ok, has_avatar)) => encode_reply(&ControlResponse::AvatarUpdated { ok, has_avatar }),
        Err(err) => encode_reply(&ControlResponse::Error {
            message: err.to_string(),
        }),
    }
}

/// Converts a server [`SessionSummary`] into its serializable [`WireSessionSummary`].
#[must_use]
pub fn session_summary_to_wire(summary: &SessionSummary) -> WireSessionSummary {
    WireSessionSummary {
        gid: summary.gid,
        name: summary.name.clone(),
        is_public: summary.is_public,
        host_uid: summary.host_uid,
        host_name: summary.host_name.clone(),
        players: summary
            .players
            .iter()
            .map(|p| WireSessionPlayer {
                uid: p.uid,
                display_name: p.display_name.clone(),
                slot: p.slot,
                is_host: p.is_host,
            })
            .collect(),
        player_count: summary.player_count,
        max_players: summary.max_players,
        migrated: summary.migrated,
        joinable: summary.joinable,
        host_password: summary.host_password.clone(),
    }
}

/// Converts a wire [`WireSessionPreference`] into the protocol [`SessionJoinPreference`].
#[must_use]
pub const fn wire_pref_to_protocol(pref: WireSessionPreference) -> SessionJoinPreference {
    match pref {
        WireSessionPreference::Auto => SessionJoinPreference::Auto,
        WireSessionPreference::JoinSession { gid } => SessionJoinPreference::JoinSession(gid),
        WireSessionPreference::CreateNewPublic => SessionJoinPreference::CreateNewPublic,
        WireSessionPreference::CreateNewPrivate => SessionJoinPreference::CreateNewPrivate,
    }
}

const fn route_kind_to_peer_mode(kind: RouteKind) -> PeerRouteMode {
    match kind {
        RouteKind::DirectP2p => PeerRouteMode::DirectP2p,
        RouteKind::RelayDerp => PeerRouteMode::DerpRelay,
        RouteKind::Unknown => PeerRouteMode::Unknown,
    }
}

fn decode_optional_avatar(encoded: Option<&str>) -> Option<Vec<u8>> {
    let raw = encoded?.trim();
    if raw.is_empty() || raw.len() > MAX_AVATAR_BASE64_LEN {
        return None;
    }
    BASE64_STANDARD.decode(raw).ok()
}

fn encode_reply(resp: &ControlResponse) -> ControlRpcOutcome {
    let bytes = serde_json::to_vec(resp).unwrap_or_else(|_| {
        br#"{"type":"error","message":"response serialization failed"}"#.to_vec()
    });
    ControlRpcOutcome::reply(bytes)
}

fn encode_reply_and_close(
    resp: &ControlResponse,
    close_code: u32,
    reason: &[u8],
) -> ControlRpcOutcome {
    let bytes = serde_json::to_vec(resp).unwrap_or_else(|_| {
        br#"{"type":"error","message":"response serialization failed"}"#.to_vec()
    });
    ControlRpcOutcome::reply_and_close(bytes, close_code, reason)
}

fn now_unix_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}
