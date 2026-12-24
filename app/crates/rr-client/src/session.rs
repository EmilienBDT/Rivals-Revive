//! Authenticated client session over `iroh` (`ControlRpc` handshake, live
//! connection state tracking, loopback bridge lifecycle, in-app session browser,
//! and one-shot `SessionJoinPreference` submission).

use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rr_api_types::{
    ClientHandshakePayload, ControlRequest, ControlResponse, IrohEndpointInfo, PROTOCOL_VERSION,
    ServerEntry, WireOnlinePlayer, WireSessionPreference, WireSessionSummary, sanitize_player_name,
};
use rr_network::endpoint::IrohNode;
use rr_network::{
    BoundBridgeAddrs, BridgePorts, ClientBridgeConfig, ClientLoopbackBridge, EndpointAddr,
    IrohConnection, RouteKind, StreamHeader, TunnelChannel, classify_connection_route,
    endpoint_addr_from_info, read_framed_message, write_framed_message, write_stream_header,
};
use tokio::sync::watch;

use crate::error::ClientError;
use crate::worker_client::WorkerClient;

/// Default deadline for one `TunnelChannel::ControlRpc` request/response exchange.
pub const DEFAULT_CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Client identity and capabilities transmitted over the encrypted `iroh` handshake.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Optional EA Account identifier used for host-side persistent bans.
    pub ea_account_id: Option<String>,
    /// Optional career save / `PersonaId` identifier.
    pub persona_id: Option<i64>,
    /// Custom or default player display name.
    pub display_name: String,
    /// Optional raw JPEG avatar bytes.
    pub avatar_bytes: Option<Vec<u8>>,
    /// Official DLC identifiers installed on this machine.
    pub installed_dlcs: Vec<String>,
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("ea_account_id", &self.ea_account_id)
            .field("persona_id", &self.persona_id)
            .field("display_name", &self.display_name)
            .field(
                "avatar_bytes_len",
                &self.avatar_bytes.as_ref().map(Vec::len),
            )
            .field("installed_dlcs", &self.installed_dlcs)
            .finish()
    }
}

/// UI-ready connection status emitted while resolving and joining a server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ClientConnectionState {
    /// Not connected to any server.
    #[default]
    Disconnected,
    /// Resolving server info or negotiating the encrypted `iroh` handshake.
    Connecting {
        /// Target server display name.
        server_name: String,
    },
    /// Authenticated and linked to the host (ready for session selection and game launch).
    Connected {
        /// Connected server display name.
        server_name: String,
        /// Remote host `iroh` endpoint info.
        endpoint: IrohEndpointInfo,
        /// Observed transport route (`DirectP2p`, `DerpRelay`, or `Unknown`).
        route: RouteKind,
        /// Assigned logical peer slot in the host's mesh router.
        peer_slot: u16,
        /// Current online players across the server.
        online_players: u16,
        /// Configured total player limit (`0` = unlimited).
        max_players: u16,
        /// Number of active `AllDrive` sessions.
        active_sessions: u16,
        /// All currently connected players (lobby and in-game).
        players: Vec<WireOnlinePlayer>,
        /// Public sessions visible in the in-app session browser.
        sessions: Vec<WireSessionSummary>,
        /// Whether the host accepted the uploaded avatar.
        avatar_accepted: bool,
    },
    /// Rejected because the player's EA Account or `PersonaId` is banned.
    Blocked {
        /// Matched EA account identifier.
        ea_account_id: String,
        /// Optional moderation reason provided by the host.
        reason: Option<String>,
    },
    /// Rejected because the supplied private server password was wrong.
    InvalidPassword,
    /// Rejected because the server reached its finite player limit.
    ServerFull {
        /// Current online player count.
        current: u16,
        /// Finite maximum player cap.
        max: u16,
    },
    /// Connection failed with a user-safe error summary.
    Error {
        /// Safe diagnostic text for UI display.
        message: String,
        /// Whether the user can usually address the issue from the UI.
        user_fixable: bool,
    },
}

/// Options controlling host connection setup and the local `127.0.0.1` loopback bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostConnectConfig {
    /// Local loopback ports bound when `start_loopback_bridge` is `true`.
    pub bridge_ports: BridgePorts,
    /// Per-RPC deadline over `TunnelChannel::ControlRpc`.
    pub rpc_timeout: Duration,
    /// Whether to automatically start [`ClientLoopbackBridge`] upon admission.
    pub start_loopback_bridge: bool,
}

impl Default for HostConnectConfig {
    fn default() -> Self {
        Self {
            bridge_ports: BridgePorts::default(),
            rpc_timeout: DEFAULT_CONTROL_RPC_TIMEOUT,
            start_loopback_bridge: true,
        }
    }
}

/// Active authenticated client link to a host over `iroh`.
#[derive(Debug)]
pub struct ConnectedHostSession {
    server_name: String,
    endpoint: IrohEndpointInfo,
    persona_id: Option<i64>,
    connection: IrohConnection,
    bridge: Option<ClientLoopbackBridge>,
    rpc_timeout: Duration,
    state_tx: watch::Sender<ClientConnectionState>,
}

impl ConnectedHostSession {
    /// Joins a public server listed in the Worker directory.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on dialing, handshake rejection, or bridge bind failure.
    pub async fn connect_public(
        node: &IrohNode,
        entry: &ServerEntry,
        identity: &ClientIdentity,
        config: HostConnectConfig,
        state_tx: Option<watch::Sender<ClientConnectionState>>,
    ) -> Result<Self, ClientError> {
        Self::connect_from_endpoint_info(
            node,
            entry.name.clone(),
            entry.endpoint.clone(),
            identity,
            config,
            state_tx,
        )
        .await
    }

    /// Resolves a password-protected private server via the Worker over HTTPS and
    /// immediately negotiates the encrypted `iroh` handshake with the host.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on password/lookup rejection, dialing failure, or ban.
    pub async fn connect_private(
        worker: &WorkerClient,
        node: &IrohNode,
        server_name: &str,
        password: &str,
        identity: &ClientIdentity,
        config: HostConnectConfig,
        state_tx: Option<watch::Sender<ClientConnectionState>>,
    ) -> Result<Self, ClientError> {
        let tx = state_tx.unwrap_or_else(|| watch::channel(ClientConnectionState::default()).0);
        let _ = tx.send_replace(ClientConnectionState::Connecting {
            server_name: server_name.trim().to_owned(),
        });

        let resolved = match worker.join_private_server(server_name, password).await {
            Ok(resp) => resp,
            Err(err) => {
                publish_error_state(&tx, &err);
                return Err(err);
            }
        };

        Self::connect_from_endpoint_info(
            node,
            resolved.server_name,
            resolved.endpoint,
            identity,
            config,
            Some(tx),
        )
        .await
    }

    /// Parses `endpoint` into an [`EndpointAddr`] and connects to the host.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if `endpoint` is invalid or the handshake fails.
    pub async fn connect_from_endpoint_info(
        node: &IrohNode,
        server_name: String,
        endpoint: IrohEndpointInfo,
        identity: &ClientIdentity,
        config: HostConnectConfig,
        state_tx: Option<watch::Sender<ClientConnectionState>>,
    ) -> Result<Self, ClientError> {
        let tx = state_tx.unwrap_or_else(|| watch::channel(ClientConnectionState::default()).0);
        let addr = match endpoint_addr_from_info(&endpoint) {
            Ok(addr) => addr,
            Err(err) => {
                let cerr = ClientError::Network(err);
                publish_error_state(&tx, &cerr);
                return Err(cerr);
            }
        };
        Self::connect_to_addr(
            node,
            server_name,
            endpoint,
            addr,
            identity,
            config,
            Some(tx),
        )
        .await
    }

    /// Connects directly to `target_addr`, executes the encrypted [`ControlRequest::Handshake`],
    /// and optionally starts the local `127.0.0.1` loopback bridge.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on validation, QUIC dialing, ban/capacity/protocol rejection,
    /// or local bridge bind failure.
    pub async fn connect_to_addr(
        node: &IrohNode,
        server_name: String,
        endpoint: IrohEndpointInfo,
        target_addr: EndpointAddr,
        identity: &ClientIdentity,
        config: HostConnectConfig,
        state_tx: Option<watch::Sender<ClientConnectionState>>,
    ) -> Result<Self, ClientError> {
        let tx = state_tx.unwrap_or_else(|| watch::channel(ClientConnectionState::default()).0);
        let _ = tx.send_replace(ClientConnectionState::Connecting {
            server_name: server_name.clone(),
        });

        let payload = match build_handshake_payload(identity) {
            Ok(p) => p,
            Err(err) => {
                publish_error_state(&tx, &err);
                return Err(err);
            }
        };

        let conn = match node.connect_with_retry(target_addr).await {
            Ok(conn) => conn,
            Err(err) => {
                let cerr = ClientError::Network(err);
                publish_error_state(&tx, &cerr);
                return Err(cerr);
            }
        };

        let reply = match send_control_rpc(
            &conn,
            &ControlRequest::Handshake(payload),
            config.rpc_timeout,
        )
        .await
        {
            Ok(reply) => reply,
            Err(err) => {
                conn.close(0u32.into(), b"handshake-error");
                publish_error_state(&tx, &err);
                return Err(err);
            }
        };

        Self::finalize_handshake(conn, endpoint, identity.persona_id, config, tx, reply).await
    }

    async fn finalize_handshake(
        conn: IrohConnection,
        endpoint: IrohEndpointInfo,
        persona_id: Option<i64>,
        config: HostConnectConfig,
        tx: watch::Sender<ClientConnectionState>,
        reply: ControlResponse,
    ) -> Result<Self, ClientError> {
        match reply {
            ControlResponse::HandshakeAllowed {
                server_name,
                peer_slot,
                online_players,
                max_players,
                active_sessions,
                players,
                sessions,
                avatar_accepted,
                ..
            } => {
                let bridge = if config.start_loopback_bridge {
                    let bridge_cfg = ClientBridgeConfig {
                        ports: config.bridge_ports,
                        local_slot: peer_slot,
                        ..ClientBridgeConfig::default()
                    };
                    match ClientLoopbackBridge::start(conn.clone(), bridge_cfg).await {
                        Ok(bridge) => Some(bridge),
                        Err(err) => {
                            conn.close(0u32.into(), b"bridge-bind-failed");
                            let cerr = ClientError::Network(err);
                            publish_error_state(&tx, &cerr);
                            return Err(cerr);
                        }
                    }
                } else {
                    None
                };

                let route = classify_connection_route(&conn).kind;
                let _ = tx.send_replace(ClientConnectionState::Connected {
                    server_name: server_name.clone(),
                    endpoint: endpoint.clone(),
                    route,
                    peer_slot,
                    online_players,
                    max_players,
                    active_sessions,
                    players,
                    sessions,
                    avatar_accepted,
                });

                Ok(Self {
                    server_name,
                    endpoint,
                    persona_id,
                    connection: conn,
                    bridge,
                    rpc_timeout: config.rpc_timeout,
                    state_tx: tx,
                })
            }
            ControlResponse::Banned {
                ea_account_id,
                reason,
            } => {
                conn.close(0u32.into(), b"banned");
                let err = ClientError::Banned {
                    ea_account_id,
                    reason,
                };
                publish_error_state(&tx, &err);
                Err(err)
            }
            ControlResponse::ServerFull { current, max } => {
                conn.close(0u32.into(), b"server-full");
                let err = ClientError::ServerFull { current, max };
                publish_error_state(&tx, &err);
                Err(err)
            }
            ControlResponse::ProtocolMismatch { expected, got } => {
                conn.close(0u32.into(), b"protocol-mismatch");
                let err = ClientError::ProtocolMismatch { expected, got };
                publish_error_state(&tx, &err);
                Err(err)
            }
            ControlResponse::Error { message } => {
                conn.close(0u32.into(), b"handshake-rejected");
                let err = ClientError::Handshake(message);
                publish_error_state(&tx, &err);
                Err(err)
            }
            other => {
                conn.close(0u32.into(), b"unexpected-reply");
                let err = ClientError::Handshake(format!("unexpected handshake reply: {other:?}"));
                publish_error_state(&tx, &err);
                Err(err)
            }
        }
    }

    /// Queries the host's active public `AllDrive` sessions for the in-app session browser.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on stream/timeout failure or unexpected reply.
    pub async fn refresh_sessions(&self) -> Result<Vec<WireSessionSummary>, ClientError> {
        let (_online, _max, _players, sessions) = self.refresh_lobby_snapshot().await?;
        Ok(sessions)
    }

    /// Queries the host's full live lobby snapshot (counts, connected players, and public sessions).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on stream/timeout failure or unexpected reply.
    pub async fn refresh_lobby_snapshot(
        &self,
    ) -> Result<(u16, u16, Vec<WireOnlinePlayer>, Vec<WireSessionSummary>), ClientError> {
        let reply = send_control_rpc(
            &self.connection,
            &ControlRequest::ListSessions,
            self.rpc_timeout,
        )
        .await?;
        match reply {
            ControlResponse::SessionsList {
                online_players,
                max_players,
                active_sessions,
                players,
                sessions,
            } => {
                let mut current = self.state_tx.borrow().clone();
                if let ClientConnectionState::Connected {
                    online_players: op,
                    max_players: mp,
                    active_sessions: acts,
                    players: pl,
                    sessions: sess,
                    ..
                } = &mut current
                {
                    *op = online_players;
                    *mp = max_players;
                    *acts = active_sessions;
                    pl.clone_from(&players);
                    sess.clone_from(&sessions);
                    let _ = self.state_tx.send_replace(current);
                }
                Ok((online_players, max_players, players, sessions))
            }
            ControlResponse::Error { message } => Err(ClientError::Handshake(message)),
            other => Err(ClientError::Handshake(format!(
                "unexpected ListSessions reply: {other:?}"
            ))),
        }
    }

    /// Submits a one-shot [`WireSessionPreference`] consumed by the host on this player's
    /// next `startMatchmaking` call when `NFS14.exe` launches.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the RPC fails or the host could not resolve a player ID.
    pub async fn set_join_preference(
        &self,
        preference: WireSessionPreference,
    ) -> Result<WireSessionPreference, ClientError> {
        self.set_join_preference_with_options(preference, None, None)
            .await
    }

    /// Submits a one-shot [`WireSessionPreference`] along with optional display name
    /// and private-session password when creating a new session.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the RPC fails or the host could not resolve a player ID.
    pub async fn set_join_preference_with_options(
        &self,
        preference: WireSessionPreference,
        session_name: Option<String>,
        session_password: Option<String>,
    ) -> Result<WireSessionPreference, ClientError> {
        let req = ControlRequest::SetJoinPreference {
            persona_id: self.persona_id,
            preference,
            session_name,
            session_password,
        };
        let reply = send_control_rpc(&self.connection, &req, self.rpc_timeout).await?;
        match reply {
            ControlResponse::JoinPreferenceAck {
                ok: true,
                preference: echoed,
            } => Ok(echoed),
            ControlResponse::JoinPreferenceAck { ok: false, .. } => Err(ClientError::Handshake(
                "host could not associate session preference with a player identity".to_owned(),
            )),
            ControlResponse::Error { message } => Err(ClientError::Handshake(message)),
            other => Err(ClientError::Handshake(format!(
                "unexpected SetJoinPreference reply: {other:?}"
            ))),
        }
    }

    /// Replaces or clears the connected player's avatar on the host over `ControlRpc`.
    /// Passing `None` deletes the avatar from the host's `ByteVault` and disk cache.
    ///
    /// Returns `true` when an avatar is now stored on the host.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the RPC fails, the host rejects the payload, or no
    /// player identity could be resolved.
    pub async fn update_avatar(&self, avatar_jpeg: Option<&[u8]>) -> Result<bool, ClientError> {
        let avatar_base64 = avatar_jpeg
            .filter(|b| !b.is_empty())
            .map(|bytes| BASE64_STANDARD.encode(bytes));
        let req = ControlRequest::UpdateAvatar {
            persona_id: self.persona_id,
            avatar_base64,
        };
        let reply = send_control_rpc(&self.connection, &req, self.rpc_timeout).await?;
        match reply {
            ControlResponse::AvatarUpdated {
                ok: true,
                has_avatar,
            } => {
                let mut current = self.state_tx.borrow().clone();
                if let ClientConnectionState::Connected {
                    avatar_accepted, ..
                } = &mut current
                {
                    *avatar_accepted = has_avatar;
                    let _ = self.state_tx.send_replace(current);
                }
                Ok(has_avatar)
            }
            ControlResponse::AvatarUpdated { ok: false, .. } => Err(ClientError::Handshake(
                "host could not associate avatar update with a player identity".to_owned(),
            )),
            ControlResponse::Error { message } => Err(ClientError::Handshake(message)),
            other => Err(ClientError::Handshake(format!(
                "unexpected UpdateAvatar reply: {other:?}"
            ))),
        }
    }

    /// Deletes the connected player's avatar from the host over `ControlRpc`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the RPC fails or the host rejects the request.
    pub async fn remove_avatar(&self) -> Result<(), ClientError> {
        let _ = self.update_avatar(None).await?;
        Ok(())
    }

    /// Updates the password for private session `gid` (allowed strictly for the current host).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the RPC fails or the server rejects the password change.
    pub async fn update_session_password(
        &self,
        gid: i64,
        new_password: String,
    ) -> Result<(), ClientError> {
        let req = ControlRequest::UpdateSessionPassword {
            gid,
            persona_id: self.persona_id,
            new_password,
        };
        let reply = send_control_rpc(&self.connection, &req, self.rpc_timeout).await?;
        match reply {
            ControlResponse::SessionPasswordUpdated { ok: true, .. } => Ok(()),
            ControlResponse::Error { message } => Err(ClientError::Handshake(message)),
            other => Err(ClientError::Handshake(format!(
                "unexpected UpdateSessionPassword reply: {other:?}"
            ))),
        }
    }

    /// Returns the display name of the connected server.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Returns the endpoint info of the connected server.
    #[must_use]
    pub const fn endpoint(&self) -> &IrohEndpointInfo {
        &self.endpoint
    }

    /// Returns the bound `127.0.0.1` loopback bridge addresses, if the bridge was started.
    #[must_use]
    pub fn bound_bridge_addrs(&self) -> Option<BoundBridgeAddrs> {
        self.bridge.as_ref().map(ClientLoopbackBridge::bound_addrs)
    }

    /// Returns the latest [`ClientConnectionState`].
    #[must_use]
    pub fn state(&self) -> ClientConnectionState {
        self.state_tx.borrow().clone()
    }

    /// Subscribes to live [`ClientConnectionState`] transitions.
    #[must_use]
    pub fn subscribe_state(&self) -> watch::Receiver<ClientConnectionState> {
        self.state_tx.subscribe()
    }

    /// Cleanly tears down the loopback bridge, closes the `iroh` connection,
    /// and transitions state back to [`ClientConnectionState::Disconnected`].
    pub async fn disconnect(self) {
        if let Some(bridge) = self.bridge {
            bridge.shutdown().await;
        }
        self.connection.close(0u32.into(), b"client-disconnect");
        let _ = self
            .state_tx
            .send_replace(ClientConnectionState::Disconnected);
    }
}

fn build_handshake_payload(
    identity: &ClientIdentity,
) -> Result<ClientHandshakePayload, ClientError> {
    let display_name = sanitize_player_name(&identity.display_name)?;
    let avatar_base64 = identity
        .avatar_bytes
        .as_deref()
        .filter(|b| !b.is_empty())
        .map(|bytes| BASE64_STANDARD.encode(bytes));
    let remove_avatar = avatar_base64.is_none();
    let payload = ClientHandshakePayload {
        protocol_version: PROTOCOL_VERSION,
        ea_account_id: identity.ea_account_id.clone(),
        persona_id: identity.persona_id,
        display_name,
        avatar_base64,
        remove_avatar,
        installed_dlcs: identity.installed_dlcs.clone(),
    };
    payload.validate()?;
    Ok(payload)
}

async fn send_control_rpc(
    conn: &IrohConnection,
    req: &ControlRequest,
    timeout: Duration,
) -> Result<ControlResponse, ClientError> {
    let encoded = serde_json::to_vec(req)
        .map_err(|err| ClientError::Internal(format!("control RPC encode failed: {err}")))?;
    let fut = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| ClientError::Handshake(format!("open control stream failed: {err}")))?;
        write_stream_header(
            &mut send,
            StreamHeader {
                channel: TunnelChannel::ControlRpc,
                src_port: 0,
            },
        )
        .await?;
        write_framed_message(&mut send, &encoded).await?;
        send.finish().map_err(|err| {
            ClientError::Handshake(format!("finish control stream failed: {err}"))
        })?;
        let Some(raw_reply) = read_framed_message(&mut recv).await? else {
            return Err(ClientError::Handshake(
                "host closed control stream without replying".to_owned(),
            ));
        };
        serde_json::from_slice::<ControlResponse>(&raw_reply)
            .map_err(|err| ClientError::Handshake(format!("invalid control RPC reply: {err}")))
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(ClientError::Handshake(
            "timed out waiting for host control RPC reply".to_owned(),
        )),
    }
}

fn publish_error_state(tx: &watch::Sender<ClientConnectionState>, err: &ClientError) {
    let next = match err {
        ClientError::InvalidPassword => ClientConnectionState::InvalidPassword,
        ClientError::Banned {
            ea_account_id,
            reason,
        } => ClientConnectionState::Blocked {
            ea_account_id: ea_account_id.clone(),
            reason: reason.clone(),
        },
        ClientError::ServerFull { current, max } => ClientConnectionState::ServerFull {
            current: *current,
            max: *max,
        },
        other => ClientConnectionState::Error {
            message: other.user_summary(),
            user_fixable: other.is_user_fixable(),
        },
    };
    let _ = tx.send_replace(next);
}
