//! Central multi-session `AllDrive` lobby manager coordinating `Blaze` Core,
//! `GameManager` (strictly capped at `6` players per session), `ByteVault`,
//! `NFS`/`SpeedWalls`, per-player notification channels, and atomic local storage.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use rr_api_types::{DEFAULT_MAX_PLAYERS, WireOnlinePlayer, is_server_full, validate_password};
use rr_core::{
    AppPaths, Argon2Params, MasterKey, decrypt_with_key, encrypt_with_key,
    generate_session_password, hash_password_with_params, verify_password,
};
use rr_protocol::blaze::{
    BlazeCoreConfig, BlazeCoreRouter, BlazeSessionState, CMD_AUTH_LIST_USER_ENTITLEMENTS2,
    CMD_AUTH_ORIGIN_LOGIN, CMD_USER_SESSIONS_RESUME_SESSION, CMD_USER_SESSIONS_UPDATE_NETWORK_INFO,
    COMP_AUTHENTICATION, COMP_USER_SESSIONS, KnownPlayer,
};
use rr_protocol::bytevault::{ByteVaultServerState, PICTURES_CATEGORY};
use rr_protocol::fire2::Fire2Frame;
use rr_protocol::gamemanager::{
    CMD_START_MATCHMAKING, COMP_GAME_MANAGER, GameManagerConfig, GameManagerEngine, GameState,
    PlayerRemovedReason, SESSION_MAX_PLAYERS as PROTOCOL_SESSION_MAX_PLAYERS,
    SessionCreationOptions, SessionJoinPreference, TargetedNotification,
    build_start_matchmaking_reply, parse_start_matchmaking_request,
};
use rr_protocol::nfs::{
    AutologContext, COMP_ASSOCIATION_LISTS, COMP_GAME_REPORTING, COMP_NFS, COMP_STATS,
    NfsAuxiliaryRouter, PlayerStatsStore,
};
use tokio::sync::{broadcast, mpsc, watch};

use super::store::{KnownPlayerProfile, LobbyProfileStore, validate_avatar_jpeg};
use crate::error::ServerError;
use crate::moderation::{
    AdmissionDecision, BanList, BanRecord, MAX_MODERATION_HISTORY, ModerationActionResult,
    ModerationEvent,
};
use crate::telemetry::{ActivityEvent, ServerTelemetry};

/// Default total server player cap (`0` = unlimited across sessions).
pub const DEFAULT_SERVER_MAX_PLAYERS: u16 = DEFAULT_MAX_PLAYERS;

/// Strict maximum number of players permitted inside a single `AllDrive` session.
pub const SESSION_MAX_PLAYERS: usize = PROTOCOL_SESSION_MAX_PLAYERS;

/// Observed `iroh` transport path mode for a connected peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PeerRouteMode {
    /// Direct encrypted QUIC P2P path.
    DirectP2p,
    /// Relayed over DERP (always used for `--relay-only` official servers).
    DerpRelay,
    /// Local loopback connection on the same machine.
    LocalLoopback,
    /// Not yet classified.
    #[default]
    Unknown,
}

/// Optional transport and EA identity metadata attached to a connected player.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlayerPeerMetadata {
    /// EA Account identifier used for persistent server bans.
    pub ea_account_id: Option<String>,
    /// Hex-encoded `iroh` `EndpointId`.
    pub iroh_endpoint_id: Option<String>,
    /// Current transport path classification.
    pub route_mode: PeerRouteMode,
    /// Assigned `PeerMeshRouter` slot, if bridged over `iroh`.
    pub peer_slot: Option<u16>,
}

/// Configuration for [`LobbyManager`].
#[derive(Debug, Clone)]
pub struct LobbyConfig {
    /// Maximum total online players on the server (`0` = unlimited).
    pub server_max_players: u16,
    /// `Blaze` Core dispatcher settings.
    pub blaze_core: BlazeCoreConfig,
    /// `GameManager` state-machine settings (session cap always clamped to `6`).
    pub game_manager: GameManagerConfig,
}

impl Default for LobbyConfig {
    fn default() -> Self {
        Self {
            server_max_players: DEFAULT_SERVER_MAX_PLAYERS,
            blaze_core: BlazeCoreConfig::default(),
            game_manager: GameManagerConfig::default(),
        }
    }
}

/// Snapshot view of one connected player exposed to UI, moderation, and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedPlayerInfo {
    /// Primary `Blaze` UID.
    pub uid: i64,
    /// EA Account identifier, if known.
    pub ea_account_id: Option<String>,
    /// Reported `PersonaId` / career save identifier, if known.
    pub persona_id: Option<i64>,
    /// Active display name.
    pub display_name: String,
    /// Whether a validated JPEG avatar is stored in `ByteVault`.
    pub has_avatar: bool,
    /// Lowercase hex `SHA-256` digest of the player's avatar, if present.
    pub avatar_sha256: Option<String>,
    /// Hex-encoded `iroh` `EndpointId`, if known.
    pub iroh_endpoint_id: Option<String>,
    /// Current transport path mode (`DirectP2p`, `DerpRelay`, `LocalLoopback`, `Unknown`).
    pub route_mode: PeerRouteMode,
    /// Assigned `PeerMeshRouter` slot, if any.
    pub peer_slot: Option<u16>,
    /// Currently joined `AllDrive` session `GID`, if any.
    pub current_session_gid: Option<i64>,
    /// Number of owned official DLC entitlements reported by this player.
    pub dlc_count: usize,
    /// Unix timestamp (seconds) when the player connected.
    pub connected_at_unix: i64,
}

/// Snapshot summary of one player seated in an `AllDrive` session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPlayerSummary {
    /// Player `Blaze` UID.
    pub uid: i64,
    /// Display name.
    pub display_name: String,
    /// Seat index (`SID`/`CSID`, `0..6`).
    pub slot: usize,
    /// `true` when this player is the current session host.
    pub is_host: bool,
    /// Player session state.
    pub state: rr_protocol::gamemanager::PlayerState,
}

/// Snapshot summary of one active `AllDrive` session for the host panel and in-app session browser.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSummary {
    /// Unique `Blaze` game identifier (`GID`).
    pub gid: i64,
    /// Display name of the session.
    pub name: String,
    /// `true` for public sessions visible in the in-app session browser.
    pub is_public: bool,
    /// Current host `Blaze` UID.
    pub host_uid: i64,
    /// Current host display name.
    pub host_name: String,
    /// Seated players ordered by slot index.
    pub players: Vec<SessionPlayerSummary>,
    /// Number of seated players (`0..=6`).
    pub player_count: usize,
    /// Maximum players allowed in this session (`1..=6`).
    pub max_players: usize,
    /// Current lifecycle state.
    pub state: GameState,
    /// `true` once this session underwent host migration.
    pub migrated: bool,
    /// `true` when a new player can join this session via public browsing/matchmaking.
    pub joinable: bool,
    /// Private session password disclosed strictly to the current session host.
    pub host_password: Option<String>,
}

impl fmt::Debug for SessionSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSummary")
            .field("gid", &self.gid)
            .field("name", &self.name)
            .field("is_public", &self.is_public)
            .field("host_uid", &self.host_uid)
            .field("host_name", &self.host_name)
            .field("players", &self.players)
            .field("player_count", &self.player_count)
            .field("max_players", &self.max_players)
            .field("state", &self.state)
            .field("migrated", &self.migrated)
            .field("joinable", &self.joinable)
            .field(
                "host_password",
                &self.host_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Complete real-time lobby snapshot used by the Host UI, Worker heartbeats, and session browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbySnapshot {
    /// Total online players across the entire server.
    pub online_players: u16,
    /// Configured total server limit (`0` = unlimited).
    pub server_max_players: u16,
    /// Number of active `AllDrive` sessions.
    pub active_sessions: u16,
    /// Connected player summaries keyed/sorted by UID.
    pub players: Vec<ConnectedPlayerInfo>,
    /// Active session summaries ordered by `GID`.
    pub sessions: Vec<SessionSummary>,
}

/// Result of dispatching one incoming `Fire2` frame through [`LobbyManager`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LobbyDispatchOutcome {
    /// Synchronous reply frame to write back to the caller.
    pub reply: Option<Fire2Frame>,
    /// Async notifications bound for the caller (written immediately after `reply`).
    pub direct_notifications: Vec<Fire2Frame>,
    /// All targeted notifications emitted during this call (already pushed to peer channels).
    pub targeted_notifications: Vec<TargetedNotification>,
    /// Game IDs whose host migration began during this call.
    pub migrations_started: Vec<i64>,
}

/// Authenticated pre-`Blaze` identity payload supplied during the encrypted `iroh` handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreBlazeHandshakeInput {
    /// Optional EA Account identifier used for persistent server bans.
    pub ea_account_id: Option<String>,
    /// Optional `PersonaId` / career save identifier.
    pub persona_id: Option<i64>,
    /// Custom or default player display name.
    pub display_name: String,
    /// Optional raw JPEG avatar bytes to validate and persist in `ByteVault`.
    pub avatar_bytes: Option<Vec<u8>>,
    /// When `true` and `avatar_bytes` is `None`, clears any stored avatar for this player.
    pub remove_avatar: bool,
    /// Official DLC identifiers installed on the client.
    pub installed_dlcs: Vec<String>,
    /// Hex-encoded `iroh` `EndpointId` of the connecting peer.
    pub iroh_endpoint_id: String,
    /// Observed transport path classification.
    pub route_mode: PeerRouteMode,
    /// Assigned logical peer slot in `PeerMeshRouter`.
    pub peer_slot: u16,
}

/// Outcome of evaluating a client's pre-`Blaze` encrypted `iroh` handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeAdmission {
    /// Client passed ban and capacity checks and may launch the loopback bridge.
    Allowed {
        /// Optional echoed `PersonaId` / assigned UID.
        assigned_uid: Option<i64>,
        /// `true` when an uploaded avatar was validated and stored.
        avatar_accepted: bool,
        /// Current online player count across the server.
        online_players: u16,
        /// Configured total server limit (`0` = unlimited).
        max_players: u16,
        /// Number of active `AllDrive` sessions.
        active_sessions: u16,
        /// Active sessions visible in the in-app session browser (public and private).
        sessions: Vec<SessionSummary>,
        /// All currently connected players (lobby and in-game).
        players: Vec<WireOnlinePlayer>,
    },
    /// Client matches an active persistent ban entry.
    Banned {
        /// Matched EA account identifier.
        ea_account_id: String,
        /// Optional moderation reason supplied by the host.
        reason: Option<String>,
    },
    /// Server reached its finite maximum player cap.
    ServerFull {
        /// Current online player count.
        current: u16,
        /// Finite maximum player cap.
        max: u16,
    },
}

#[derive(Debug, Clone)]
struct StoredHandshakeMeta {
    ea_account_id: Option<String>,
    iroh_endpoint_id: String,
    route_mode: PeerRouteMode,
    peer_slot: u16,
    dlc_count: usize,
}

#[derive(Debug, Clone)]
struct ConnectedLobbyPeer {
    peer_slot: u16,
    ea_account_id: Option<String>,
    persona_id: Option<i64>,
    display_name: String,
    has_avatar: bool,
    avatar_sha256: Option<String>,
    iroh_endpoint_id: String,
    route_mode: PeerRouteMode,
    dlc_count: usize,
    connected_at_unix: i64,
}

#[derive(Debug)]
struct OnlinePlayerRecord {
    info: ConnectedPlayerInfo,
    notify_tx: Option<mpsc::UnboundedSender<Fire2Frame>>,
    disconnect_tx: Option<watch::Sender<bool>>,
}

struct PrivateSessionSecret {
    password_hash: String,
    sealed_password: Vec<u8>,
}

impl fmt::Debug for PrivateSessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateSessionSecret")
            .field("password_hash", &"[REDACTED]")
            .field("sealed_password_len", &self.sealed_password.len())
            .finish()
    }
}

/// Central multi-session lobby state coordinating all connected clients.
#[derive(Debug)]
pub struct LobbyManager {
    config: LobbyConfig,
    blaze_core: BlazeCoreRouter,
    game_manager: GameManagerEngine,
    bytevault: ByteVaultServerState,
    stats_store: PlayerStatsStore,
    profile_store: Option<LobbyProfileStore>,
    known_profiles: BTreeMap<i64, KnownPlayerProfile>,
    online_players: BTreeMap<i64, OnlinePlayerRecord>,
    connected_lobby_peers: BTreeMap<u16, ConnectedLobbyPeer>,
    pending_preferences: BTreeMap<i64, SessionJoinPreference>,
    pending_preferences_by_slot: BTreeMap<u16, SessionJoinPreference>,
    pending_creation_options: BTreeMap<i64, SessionCreationOptions>,
    pending_creation_options_by_slot: BTreeMap<u16, SessionCreationOptions>,
    pending_handshakes_by_persona: BTreeMap<i64, StoredHandshakeMeta>,
    pending_handshakes_by_slot: BTreeMap<u16, PreBlazeHandshakeInput>,
    peer_slot_identities: BTreeMap<u16, Option<i64>>,
    session_secret_key: MasterKey,
    session_passwords: BTreeMap<i64, PrivateSessionSecret>,
    ban_list: BanList,
    moderation_history: VecDeque<ModerationEvent>,
    moderation_tx: broadcast::Sender<ModerationEvent>,
    telemetry: Option<Arc<ServerTelemetry>>,
}

impl LobbyManager {
    /// Creates a new [`LobbyManager`], optionally restoring persisted profiles,
    /// validated JPEG avatars, encrypted banlist, and `GameReporting`/`SpeedWalls` stats.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Io`] or [`ServerError::Internal`] if creating required
    /// directories or reading an existing encrypted banlist fails.
    pub fn new(config: LobbyConfig, data_root: Option<&Path>) -> Result<Self, ServerError> {
        let ban_list = if let Some(root) = data_root {
            BanList::open(&AppPaths::from_root(root))?
        } else {
            BanList::in_memory()
        };
        Self::build_inner(config, data_root, ban_list)
    }

    /// Creates a [`LobbyManager`] storing profiles, avatars, stats, and encrypted
    /// moderation banlist consistently under `paths.data_dir()`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if storage initialization or banlist decryption fails.
    pub fn with_app_paths(config: LobbyConfig, paths: &AppPaths) -> Result<Self, ServerError> {
        let ban_list = BanList::open(paths)?;
        Self::build_inner(config, Some(&paths.data_dir()), ban_list)
    }

    fn build_inner(
        mut config: LobbyConfig,
        data_root: Option<&Path>,
        ban_list: BanList,
    ) -> Result<Self, ServerError> {
        config.game_manager.max_players_per_session = config
            .game_manager
            .max_players_per_session
            .clamp(1, SESSION_MAX_PLAYERS);

        let mut blaze_core = BlazeCoreRouter::new(config.blaze_core.clone());
        let mut bytevault = ByteVaultServerState::new();
        let (profile_store, mut known_profiles, stats_store) = if let Some(root) = data_root {
            let store = LobbyProfileStore::from_data_root(root);
            store.ensure_dirs()?;
            let mut profiles = store.load_profiles();
            let loaded_avatars = store.load_avatars_into(&mut bytevault);
            for (uid, digest) in loaded_avatars {
                if let Some(profile) = profiles.get_mut(&uid) {
                    profile.avatar_sha256 = Some(digest);
                }
            }
            let stats = PlayerStatsStore::open(root);
            (Some(store), profiles, stats)
        } else {
            (None, BTreeMap::new(), PlayerStatsStore::new_in_memory())
        };

        for profile in known_profiles.values() {
            let aliases = profile.persona_id.into_iter().collect();
            blaze_core.register_player(KnownPlayer {
                uid: profile.uid,
                persona: profile.display_name.clone(),
                email: rr_protocol::blaze::DEFAULT_PLAYER_EMAIL.to_owned(),
                addr: rr_protocol::blaze::common::IpPairAddr::default(),
                aliases,
            });
        }

        // Remove stale digests if the backing avatar file is absent.
        for profile in known_profiles.values_mut() {
            if profile.avatar_sha256.is_some() && bytevault.picture(profile.uid).is_none() {
                profile.avatar_sha256 = None;
            }
        }

        let session_secret_key =
            MasterKey::generate().map_err(|err| ServerError::Internal(err.to_string()))?;
        let (moderation_tx, _) = broadcast::channel(256);
        Ok(Self {
            game_manager: GameManagerEngine::new(config.game_manager),
            config,
            blaze_core,
            bytevault,
            stats_store,
            profile_store,
            known_profiles,
            online_players: BTreeMap::new(),
            connected_lobby_peers: BTreeMap::new(),
            pending_preferences: BTreeMap::new(),
            pending_preferences_by_slot: BTreeMap::new(),
            pending_creation_options: BTreeMap::new(),
            pending_creation_options_by_slot: BTreeMap::new(),
            pending_handshakes_by_persona: BTreeMap::new(),
            pending_handshakes_by_slot: BTreeMap::new(),
            peer_slot_identities: BTreeMap::new(),
            session_secret_key,
            session_passwords: BTreeMap::new(),
            ban_list,
            moderation_history: VecDeque::new(),
            moderation_tx,
            telemetry: None,
        })
    }

    /// Attaches a real-time [`ServerTelemetry`] hub receiving structured player,
    /// session, migration, and moderation activity events.
    pub fn set_telemetry(&mut self, telemetry: Arc<ServerTelemetry>) {
        self.telemetry = Some(telemetry);
    }

    /// Returns the configured total server player cap (`0` = unlimited).
    #[must_use]
    pub const fn server_max_players(&self) -> u16 {
        self.config.server_max_players
    }

    /// Returns the number of currently online players across lobby and sessions
    /// (deduplicated so a player transitioning from lobby to in-game is counted once).
    #[must_use]
    pub fn online_count(&self) -> u16 {
        let mut count = self.online_players.len();
        for peer in self.connected_lobby_peers.values() {
            if !self.lobby_peer_is_in_game(peer) {
                count += 1;
            }
        }
        u16::try_from(count).unwrap_or(u16::MAX)
    }

    fn lobby_peer_is_in_game(&self, peer: &ConnectedLobbyPeer) -> bool {
        self.online_players.values().any(|rec| {
            rec.info.peer_slot == Some(peer.peer_slot)
                || (peer.persona_id.is_some()
                    && (Some(rec.info.uid) == peer.persona_id
                        || rec.info.persona_id == peer.persona_id))
        })
    }

    /// Returns the deduplicated list of currently connected players (lobby and in-game).
    #[must_use]
    pub fn list_online_players(&self) -> Vec<WireOnlinePlayer> {
        let mut out = Vec::with_capacity(self.online_players.len() + self.connected_lobby_peers.len());
        for (&uid, rec) in &self.online_players {
            out.push(WireOnlinePlayer {
                peer_slot: rec.info.peer_slot.unwrap_or(0),
                uid: Some(uid),
                display_name: rec.info.display_name.clone(),
                in_game: true,
                session_gid: rec.info.current_session_gid,
            });
        }
        for peer in self.connected_lobby_peers.values() {
            if self.lobby_peer_is_in_game(peer) {
                continue;
            }
            out.push(WireOnlinePlayer {
                peer_slot: peer.peer_slot,
                uid: peer.persona_id,
                display_name: peer.display_name.clone(),
                in_game: false,
                session_gid: None,
            });
        }
        out.sort_by(|a, b| {
            a.peer_slot
                .cmp(&b.peer_slot)
                .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
        });
        out
    }

    /// Returns the number of currently active `AllDrive` sessions.
    #[must_use]
    pub fn active_session_count(&self) -> u16 {
        u16::try_from(self.game_manager.games().count()).unwrap_or(u16::MAX)
    }

    /// Returns live `(online_players, active_sessions)` counts for Worker heartbeats.
    #[must_use]
    pub fn live_counts(&self) -> (u16, u16) {
        (self.online_count(), self.active_session_count())
    }

    /// Checks whether a new player (or reconnecting `uid`) can enter the server
    /// without violating `server_max_players` (`0` = unlimited).
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::ServerFull`] when the server has a finite cap and is full.
    pub fn can_accept_player(&self, uid: Option<i64>) -> Result<(), ServerError> {
        if let Some(id) = uid
            && self.online_players.contains_key(&id)
        {
            return Ok(());
        }
        let current = self.online_count();
        if is_server_full(current, self.config.server_max_players) {
            return Err(ServerError::ServerFull {
                current,
                max: self.config.server_max_players,
            });
        }
        Ok(())
    }

    /// Evaluates a pre-`Blaze` encrypted `iroh` client handshake, persisting optional
    /// identity, DLC count, and JPEG avatar metadata when allowed.
    #[allow(clippy::too_many_lines)]
    pub fn apply_client_handshake(
        &mut self,
        input: PreBlazeHandshakeInput,
        now_secs: i64,
    ) -> HandshakeAdmission {
        if let AdmissionDecision::Banned {
            ea_account_id,
            reason,
        } =
            self.check_client_admission(input.ea_account_id.as_deref(), input.persona_id, now_secs)
        {
            return HandshakeAdmission::Banned {
                ea_account_id,
                reason,
            };
        }
        if let Err(ServerError::ServerFull { current, max }) =
            self.can_accept_player(input.persona_id)
        {
            return HandshakeAdmission::ServerFull { current, max };
        }

        let display_name = rr_api_types::sanitize_player_name(&input.display_name)
            .unwrap_or_else(|_| "Racer".to_owned());
        let dlc_count = input.installed_dlcs.len();
        let peer_slot = input.peer_slot;
        let persona_id = input.persona_id;
        let already_in_lobby = self.connected_lobby_peers.contains_key(&peer_slot);
        let already_in_game = persona_id.is_some_and(|uid| self.online_players.contains_key(&uid))
            || self
                .online_players
                .values()
                .any(|r| r.info.peer_slot == Some(peer_slot));

        self.peer_slot_identities.insert(peer_slot, persona_id);

        let mut avatar_accepted = false;
        let mut avatar_sha256 = None;
        if let Some(uid) = persona_id {
            if let Some(bytes) = input.avatar_bytes.clone() {
                match self.store_player_avatar(uid, bytes) {
                    Ok(digest) => {
                        avatar_accepted = true;
                        avatar_sha256 = Some(digest);
                    }
                    Err(err) => {
                        tracing::warn!(uid, error = %err, "rejected invalid handshake avatar");
                    }
                }
            } else if input.remove_avatar {
                let _ = self.remove_player_avatar(uid);
            } else {
                avatar_sha256 = self
                    .known_profiles
                    .get(&uid)
                    .and_then(|p| p.avatar_sha256.clone());
            }
            self.record_handshake_profile(
                uid,
                input.ea_account_id.as_deref(),
                display_name.clone(),
                dlc_count,
                now_secs,
            );
            self.pending_handshakes_by_persona.insert(
                uid,
                StoredHandshakeMeta {
                    ea_account_id: input.ea_account_id.clone(),
                    iroh_endpoint_id: input.iroh_endpoint_id.clone(),
                    route_mode: input.route_mode,
                    peer_slot,
                    dlc_count,
                },
            );
            self.update_peer_metadata(
                uid,
                PlayerPeerMetadata {
                    ea_account_id: input.ea_account_id.clone(),
                    iroh_endpoint_id: Some(input.iroh_endpoint_id.clone()),
                    route_mode: input.route_mode,
                    peer_slot: Some(peer_slot),
                },
            );
        }

        self.pending_handshakes_by_slot.insert(
            peer_slot,
            PreBlazeHandshakeInput {
                display_name: display_name.clone(),
                ..input.clone()
            },
        );
        self.connected_lobby_peers.insert(
            peer_slot,
            ConnectedLobbyPeer {
                peer_slot,
                ea_account_id: input.ea_account_id,
                persona_id,
                display_name: display_name.clone(),
                has_avatar: avatar_accepted || avatar_sha256.is_some(),
                avatar_sha256,
                iroh_endpoint_id: input.iroh_endpoint_id,
                route_mode: input.route_mode,
                dlc_count,
                connected_at_unix: now_secs,
            },
        );

        if !already_in_lobby && !already_in_game {
            let online_players = self.online_count();
            self.emit_activity(ActivityEvent::PlayerJoinedServer {
                uid: persona_id.unwrap_or(-i64::from(peer_slot)),
                display_name,
                online_players,
                at_unix: now_secs,
            });
        }

        HandshakeAdmission::Allowed {
            assigned_uid: persona_id,
            avatar_accepted,
            online_players: self.online_count(),
            max_players: self.config.server_max_players,
            active_sessions: self.active_session_count(),
            sessions: self.list_all_sessions_for_peer(peer_slot),
            players: self.list_online_players(),
        }
    }

    fn record_handshake_profile(
        &mut self,
        uid: i64,
        ea_account_id: Option<&str>,
        display_name: String,
        dlc_count: usize,
        now_secs: i64,
    ) {
        let entry = self
            .known_profiles
            .entry(uid)
            .or_insert_with(|| KnownPlayerProfile {
                uid,
                ea_account_id: ea_account_id.map(str::to_owned),
                persona_id: Some(uid),
                display_name: display_name.clone(),
                avatar_sha256: None,
                dlc_count,
                last_seen_unix: now_secs,
            });
        if let Some(ea_id) = ea_account_id {
            entry.ea_account_id = Some(ea_id.to_owned());
        }
        entry.persona_id = Some(uid);
        entry.display_name = display_name;
        entry.dlc_count = dlc_count;
        entry.last_seen_unix = now_secs;
        self.persist_profiles_best_effort();
    }

    /// Sets the one-shot [`SessionJoinPreference`] for the identity associated with
    /// `persona_id` (falling back to the identity recorded for `peer_slot` during handshake).
    /// Returns `true` when a target identity was resolved.
    pub fn set_join_preference_for_peer(
        &mut self,
        peer_slot: u16,
        persona_id: Option<i64>,
        preference: SessionJoinPreference,
    ) -> bool {
        self.set_join_preference_with_options_for_peer(
            peer_slot,
            persona_id,
            preference,
            SessionCreationOptions::default(),
        )
    }

    /// Pre-populates a new `Blaze` TCP session using the identity transmitted by
    /// `peer_slot` during its encrypted `iroh` `ControlRequest::Handshake`.
    pub fn attach_blaze_peer(&self, peer_slot: u16, session: &mut BlazeSessionState) {
        let Some(hs) = self.pending_handshakes_by_slot.get(&peer_slot) else {
            return;
        };
        if session.persona.is_none() {
            session.persona = Some(hs.display_name.clone());
        }
        if let Some(pid) = hs.persona_id {
            if session.persona_id.is_none() {
                session.persona_id = Some(pid);
            }
            if session.uid.is_none() {
                session.uid = Some(pid);
            }
        }
    }

    /// Associates an authenticated `Blaze` UID with its originating `iroh` `peer_slot`
    /// and transfers any handshake metadata (EA ID, endpoint ID, route mode, DLC count).
    pub fn link_uid_to_peer_slot(&mut self, uid: i64, peer_slot: u16) {
        let hs = self.pending_handshakes_by_slot.get(&peer_slot).cloned();
        if let Some(record) = self.online_players.get_mut(&uid) {
            record.info.peer_slot = Some(peer_slot);
            if let Some(ref input) = hs {
                if record.info.ea_account_id.is_none() {
                    record.info.ea_account_id.clone_from(&input.ea_account_id);
                }
                if record.info.iroh_endpoint_id.is_none() {
                    record.info.iroh_endpoint_id = Some(input.iroh_endpoint_id.clone());
                }
                if record.info.route_mode == PeerRouteMode::Unknown {
                    record.info.route_mode = input.route_mode;
                }
                record.info.dlc_count = record.info.dlc_count.max(input.installed_dlcs.len());
            }
        }
        self.peer_slot_identities
            .entry(peer_slot)
            .and_modify(|existing| {
                if existing.is_none() {
                    *existing = Some(uid);
                }
            })
            .or_insert(Some(uid));
        if let Some(input) = hs
            && let Some(bytes) = input.avatar_bytes
            && self.bytevault.picture(uid).is_none()
        {
            let _ = self.store_player_avatar(uid, bytes);
        }
    }

    /// Removes a disconnected `iroh` peer slot from the pre-Blaze lobby registry and
    /// cleans up any linked `Blaze` player session if still present.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if removing a linked session triggers an error.
    pub fn disconnect_peer_slot(
        &mut self,
        peer_slot: u16,
        now_secs: i64,
    ) -> Result<(Vec<TargetedNotification>, Vec<i64>), ServerError> {
        let lobby_peer = self.connected_lobby_peers.remove(&peer_slot);
        let _ = self.pending_handshakes_by_slot.remove(&peer_slot);
        let _ = self.pending_preferences_by_slot.remove(&peer_slot);
        let _ = self.pending_creation_options_by_slot.remove(&peer_slot);
        let _ = self.peer_slot_identities.remove(&peer_slot);

        let linked_uid = self
            .online_players
            .iter()
            .find(|(_, rec)| rec.info.peer_slot == Some(peer_slot))
            .map(|(&uid, _)| uid);
        if let Some(uid) = linked_uid {
            return self.disconnect_player(uid, now_secs);
        }

        if let Some(peer) = lobby_peer {
            let online_players = self.online_count();
            self.emit_activity(ActivityEvent::PlayerLeftServer {
                uid: peer.persona_id.unwrap_or(-i64::from(peer_slot)),
                display_name: peer.display_name,
                online_players,
                at_unix: now_secs,
            });
        }
        Ok((Vec::new(), Vec::new()))
    }

    /// Sets the one-shot [`SessionJoinPreference`] and optional session creation metadata
    /// for the identity resolved from `persona_id` (falling back to `peer_slot`).
    pub fn set_join_preference_with_options_for_peer(
        &mut self,
        peer_slot: u16,
        persona_id: Option<i64>,
        preference: SessionJoinPreference,
        options: SessionCreationOptions,
    ) -> bool {
        let is_create = matches!(
            preference,
            SessionJoinPreference::CreateNewPublic | SessionJoinPreference::CreateNewPrivate
        );
        let target =
            persona_id.or_else(|| self.peer_slot_identities.get(&peer_slot).copied().flatten());
        if let Some(uid) = target {
            self.set_join_preference(uid, preference);
            if is_create {
                self.pending_creation_options.insert(uid, options);
            } else {
                self.pending_creation_options.remove(&uid);
            }
            true
        } else if self.connected_lobby_peers.contains_key(&peer_slot) {
            if preference == SessionJoinPreference::Auto {
                self.pending_preferences_by_slot.remove(&peer_slot);
                self.pending_creation_options_by_slot.remove(&peer_slot);
            } else {
                self.pending_preferences_by_slot
                    .insert(peer_slot, preference);
                if is_create {
                    self.pending_creation_options_by_slot
                        .insert(peer_slot, options);
                } else {
                    self.pending_creation_options_by_slot.remove(&peer_slot);
                }
            }
            true
        } else {
            false
        }
    }

    /// Sets the one-shot [`SessionJoinPreference`] consumed by `uid`'s next `startMatchmaking` call.
    pub fn set_join_preference(&mut self, uid: i64, preference: SessionJoinPreference) {
        if preference == SessionJoinPreference::Auto {
            self.pending_preferences.remove(&uid);
        } else {
            self.pending_preferences.insert(uid, preference);
        }
    }

    /// Returns the pending [`SessionJoinPreference`] for `uid` without consuming it.
    #[must_use]
    pub fn peek_join_preference(&self, uid: i64) -> SessionJoinPreference {
        self.pending_preferences
            .get(&uid)
            .copied()
            .unwrap_or_default()
    }

    /// Attaches or updates `iroh` transport and EA identity metadata for an online player.
    pub fn update_peer_metadata(&mut self, uid: i64, meta: PlayerPeerMetadata) {
        if let Some(record) = self.online_players.get_mut(&uid) {
            if meta.ea_account_id.is_some() {
                record.info.ea_account_id.clone_from(&meta.ea_account_id);
            }
            if meta.iroh_endpoint_id.is_some() {
                record
                    .info
                    .iroh_endpoint_id
                    .clone_from(&meta.iroh_endpoint_id);
            }
            if meta.route_mode != PeerRouteMode::Unknown {
                record.info.route_mode = meta.route_mode;
            }
            if meta.peer_slot.is_some() {
                record.info.peer_slot = meta.peer_slot;
            }
        }
        if let Some(ea_id) = meta.ea_account_id
            && let Some(profile) = self.known_profiles.get_mut(&uid)
        {
            profile.ea_account_id = Some(ea_id);
            self.persist_profiles_best_effort();
        }
    }

    /// Dispatches one incoming `Fire2` frame across `Blaze` Core, `GameManager`,
    /// and `NFS`/`Stats`/`GameReporting` using the shared lobby state.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::PlayerBanned`] if the client matches an active EA ban,
    /// [`ServerError::ServerFull`] if an excess player tries to log in when
    /// `server_max_players > 0`, or [`ServerError::Internal`] on protocol encoding errors.
    pub fn handle_blaze_frame(
        &mut self,
        session: &mut BlazeSessionState,
        frame: &Fire2Frame,
        notify_tx: Option<&mpsc::UnboundedSender<Fire2Frame>>,
        now_secs: i64,
    ) -> Result<LobbyDispatchOutcome, ServerError> {
        self.handle_blaze_frame_with_disconnect(session, frame, notify_tx, None, now_secs)
    }

    /// Dispatches one incoming `Fire2` frame while attaching an optional forced-disconnect
    /// signal used by kick/ban moderation actions.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::PlayerBanned`] if the client matches an active EA ban,
    /// [`ServerError::ServerFull`] if the finite server cap is reached, or
    /// [`ServerError::Internal`] on protocol encoding errors.
    pub fn handle_blaze_frame_with_disconnect(
        &mut self,
        session: &mut BlazeSessionState,
        frame: &Fire2Frame,
        notify_tx: Option<&mpsc::UnboundedSender<Fire2Frame>>,
        disconnect_tx: Option<&watch::Sender<bool>>,
        now_secs: i64,
    ) -> Result<LobbyDispatchOutcome, ServerError> {
        // Guard logins and session resumptions against bans and the finite server cap.
        if matches!(
            (frame.component, frame.command),
            (COMP_AUTHENTICATION, CMD_AUTH_ORIGIN_LOGIN)
                | (COMP_USER_SESSIONS, CMD_USER_SESSIONS_RESUME_SESSION)
        ) {
            let known_ea = session.uid.and_then(|u| self.known_ea_id_for_uid(u));
            self.enforce_client_admission(known_ea.as_deref(), session.persona_id, now_secs)?;
            self.can_accept_player(session.uid)?;
        }

        if let Some(core_outcome) = self
            .blaze_core
            .handle_frame(session, frame, now_secs)
            .map_err(|err| ServerError::Internal(err.to_string()))?
        {
            if (frame.component, frame.command)
                == (COMP_AUTHENTICATION, CMD_AUTH_LIST_USER_ENTITLEMENTS2)
                && let Some(pid) = session.persona_id
            {
                let known_ea = session.uid.and_then(|u| self.known_ea_id_for_uid(u));
                if let Err(err) =
                    self.enforce_client_admission(known_ea.as_deref(), Some(pid), now_secs)
                {
                    if let Some(uid) = session.uid {
                        let _ = self.expel_player_with_reason(
                            uid,
                            PlayerRemovedReason::PlayerKicked,
                            now_secs,
                        );
                    }
                    return Err(err);
                }
            }

            if let Some(uid) = session.uid {
                self.sync_authenticated_player(uid, session, notify_tx, disconnect_tx, now_secs);
                if (frame.component, frame.command)
                    == (COMP_USER_SESSIONS, CMD_USER_SESSIONS_UPDATE_NETWORK_INFO)
                {
                    self.game_manager.update_player_addr(uid, session.addr);
                }
            }
            return Ok(LobbyDispatchOutcome {
                reply: Some(core_outcome.reply),
                direct_notifications: core_outcome.notifications,
                targeted_notifications: Vec::new(),
                migrations_started: Vec::new(),
            });
        }

        if frame.component == COMP_GAME_MANAGER {
            return self.handle_game_manager_frame(session, frame, now_secs);
        }

        if matches!(
            frame.component,
            COMP_STATS | COMP_ASSOCIATION_LISTS | COMP_GAME_REPORTING | COMP_NFS
        ) {
            return self.handle_nfs_frame(session, frame, now_secs);
        }

        Ok(LobbyDispatchOutcome::default())
    }

    /// Evaluates whether a connecting client presenting `ea_account_id` / `persona_id`
    /// is allowed or banned. Records a [`ModerationEvent::BannedConnectionRejected`] event
    /// when denied.
    pub fn check_client_admission(
        &mut self,
        ea_account_id: Option<&str>,
        persona_id: Option<i64>,
        now_secs: i64,
    ) -> AdmissionDecision {
        let Some(rec) = self.ban_list.check(ea_account_id, persona_id) else {
            return AdmissionDecision::Allowed;
        };
        let matched_ea_id = rec.ea_account_id.clone();
        let reason = rec.reason.clone();
        self.record_moderation_event(ModerationEvent::BannedConnectionRejected {
            ea_account_id: ea_account_id.map(str::to_owned),
            persona_id,
            matched_ea_id: matched_ea_id.clone(),
            at_unix: now_secs,
        });
        AdmissionDecision::Banned {
            ea_account_id: matched_ea_id,
            reason,
        }
    }

    /// Enforces banlist admission, returning [`ServerError::PlayerBanned`] when denied.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::PlayerBanned`] if the client matches an active ban entry.
    pub fn enforce_client_admission(
        &mut self,
        ea_account_id: Option<&str>,
        persona_id: Option<i64>,
        now_secs: i64,
    ) -> Result<(), ServerError> {
        match self.check_client_admission(ea_account_id, persona_id, now_secs) {
            AdmissionDecision::Allowed => Ok(()),
            AdmissionDecision::Banned {
                ea_account_id,
                reason,
            } => Err(ServerError::PlayerBanned {
                ea_account_id,
                reason,
            }),
        }
    }

    /// Kicks an online player: emits `NotifyPlayerRemoved` (`4/40`, `REAS = PlayerKicked`),
    /// signals the player's `Blaze` task to close immediately, and returns the `iroh`
    /// `peer_slot` to disconnect from `PeerMeshRouter`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] if `uid` is not online or
    /// [`ServerError::Internal`] if building removal/migration notifications fails.
    pub fn kick_player(
        &mut self,
        uid: i64,
        reason: Option<String>,
        now_secs: i64,
    ) -> Result<ModerationActionResult, ServerError> {
        let Some(online) = self.online_players.get(&uid).map(|r| r.info.clone()) else {
            return Err(ServerError::InvalidConfig(format!(
                "player {uid} is not currently online"
            )));
        };
        let (notifications, migrations_started) =
            self.expel_player_with_reason(uid, PlayerRemovedReason::PlayerKicked, now_secs)?;
        let event = ModerationEvent::PlayerKicked {
            uid,
            ea_account_id: online.ea_account_id,
            display_name: online.display_name,
            session_gid: online.current_session_gid,
            reason,
            at_unix: now_secs,
        };
        self.record_moderation_event(event.clone());
        Ok(ModerationActionResult {
            kicked_uid: Some(uid),
            peer_slot: online.peer_slot,
            notifications,
            migrations_started,
            event,
        })
    }

    /// Permanently bans a player by EA Account ID (plus associated `PersonaId`), persists
    /// the encrypted banlist atomically, and expels the player immediately if online.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] if no EA Account ID can be resolved or
    /// [`ServerError::Internal`] if encryption/persistence or notification encoding fails.
    pub fn ban_player(
        &mut self,
        uid: i64,
        ea_account_id_override: Option<String>,
        reason: Option<String>,
        now_secs: i64,
    ) -> Result<ModerationActionResult, ServerError> {
        let online_info = self.online_players.get(&uid).map(|r| r.info.clone());
        let profile = self.known_profiles.get(&uid).cloned();
        let ea_account_id = ea_account_id_override
            .or_else(|| online_info.as_ref().and_then(|i| i.ea_account_id.clone()))
            .or_else(|| profile.as_ref().and_then(|p| p.ea_account_id.clone()))
            .ok_or_else(|| {
                ServerError::InvalidConfig(format!(
                    "cannot ban player {uid}: EA Account ID is unknown"
                ))
            })?;

        let mut persona_ids = Vec::new();
        if let Some(pid) = online_info.as_ref().and_then(|i| i.persona_id) {
            persona_ids.push(pid);
        }
        if let Some(pid) = profile.as_ref().and_then(|p| p.persona_id) {
            persona_ids.push(pid);
        }
        let display_name = online_info
            .as_ref()
            .map(|i| i.display_name.clone())
            .or_else(|| profile.map(|p| p.display_name))
            .unwrap_or_else(|| format!("Racer{uid}"));
        let session_gid = online_info.as_ref().and_then(|i| i.current_session_gid);
        let peer_slot = online_info.as_ref().and_then(|i| i.peer_slot);

        let stored = self.ban_list.ban(BanRecord {
            ea_account_id,
            persona_ids,
            last_display_name: display_name.clone(),
            reason: reason.clone(),
            banned_at_unix: now_secs,
        })?;

        let (notifications, migrations_started, kicked_uid) = if online_info.is_some() {
            let (notes, migs) =
                self.expel_player_with_reason(uid, PlayerRemovedReason::PlayerKicked, now_secs)?;
            (notes, migs, Some(uid))
        } else {
            (Vec::new(), Vec::new(), None)
        };

        let event = ModerationEvent::PlayerBanned {
            uid: kicked_uid,
            ea_account_id: stored.ea_account_id,
            persona_ids: stored.persona_ids,
            display_name,
            session_gid,
            reason,
            at_unix: now_secs,
        };
        self.record_moderation_event(event.clone());
        Ok(ModerationActionResult {
            kicked_uid,
            peer_slot,
            notifications,
            migrations_started,
            event,
        })
    }

    /// Bans an EA Account ID directly (even when offline) and expels any matching online player.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] on invalid EA ID or [`ServerError::Internal`]
    /// on encrypted storage or notification errors.
    pub fn ban_ea_account(
        &mut self,
        ea_account_id: String,
        persona_ids: Vec<i64>,
        display_name: String,
        reason: Option<String>,
        now_secs: i64,
    ) -> Result<ModerationActionResult, ServerError> {
        let stored = self.ban_list.ban(BanRecord {
            ea_account_id,
            persona_ids,
            last_display_name: display_name,
            reason: reason.clone(),
            banned_at_unix: now_secs,
        })?;

        let matching_uid = self
            .online_players
            .iter()
            .find(|(_, rec)| {
                self.ban_list
                    .check(rec.info.ea_account_id.as_deref(), rec.info.persona_id)
                    .is_some()
            })
            .map(|(&uid, _)| uid);

        let (kicked_uid, peer_slot, session_gid, notifications, migrations_started) =
            if let Some(uid) = matching_uid {
                let info = self.online_players.get(&uid).map(|r| r.info.clone());
                let (notes, migs) = self.expel_player_with_reason(
                    uid,
                    PlayerRemovedReason::PlayerKicked,
                    now_secs,
                )?;
                (
                    Some(uid),
                    info.as_ref().and_then(|i| i.peer_slot),
                    info.as_ref().and_then(|i| i.current_session_gid),
                    notes,
                    migs,
                )
            } else {
                (None, None, None, Vec::new(), Vec::new())
            };

        let event = ModerationEvent::PlayerBanned {
            uid: kicked_uid,
            ea_account_id: stored.ea_account_id,
            persona_ids: stored.persona_ids,
            display_name: stored.last_display_name,
            session_gid,
            reason,
            at_unix: now_secs,
        };
        self.record_moderation_event(event.clone());
        Ok(ModerationActionResult {
            kicked_uid,
            peer_slot,
            notifications,
            migrations_started,
            event,
        })
    }

    /// Removes an EA Account ID from the encrypted banlist.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] on invalid EA ID or [`ServerError::Internal`]
    /// if updating the encrypted banlist fails.
    pub fn unban_ea_account(
        &mut self,
        ea_account_id: &str,
        now_secs: i64,
    ) -> Result<Option<BanRecord>, ServerError> {
        let removed = self.ban_list.unban(ea_account_id)?;
        if let Some(rec) = &removed {
            self.record_moderation_event(ModerationEvent::PlayerUnbanned {
                ea_account_id: rec.ea_account_id.clone(),
                display_name: rec.last_display_name.clone(),
                at_unix: now_secs,
            });
        }
        Ok(removed)
    }

    /// Returns all currently banned EA Account records.
    #[must_use]
    pub fn list_bans(&self) -> Vec<BanRecord> {
        self.ban_list.list()
    }

    /// Checks without recording an audit event whether `ea_account_id` or `persona_id` is banned.
    #[must_use]
    pub fn is_banned(
        &self,
        ea_account_id: Option<&str>,
        persona_id: Option<i64>,
    ) -> Option<BanRecord> {
        self.ban_list.check(ea_account_id, persona_id).cloned()
    }

    /// Returns the encrypted banlist path when backed by disk storage.
    #[must_use]
    pub fn banlist_path(&self) -> Option<&Path> {
        self.ban_list.file_path()
    }

    /// Returns a snapshot of recent moderation events in chronological order.
    #[must_use]
    pub fn moderation_history(&self) -> Vec<ModerationEvent> {
        self.moderation_history.iter().cloned().collect()
    }

    /// Subscribes to live moderation events (`Kick`, `Ban`, `Unban`, `BannedConnectionRejected`).
    #[must_use]
    pub fn subscribe_moderation_events(&self) -> broadcast::Receiver<ModerationEvent> {
        self.moderation_tx.subscribe()
    }

    /// Removes a player from the online registry and every active session, starting
    /// host migration when appropriate and pushing notifications to remaining peers.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if encoding removal/migration notifications fails.
    pub fn disconnect_player(
        &mut self,
        uid: i64,
        now_secs: i64,
    ) -> Result<(Vec<TargetedNotification>, Vec<i64>), ServerError> {
        let before = self.capture_session_state();
        let removed_info = self.online_players.remove(&uid).map(|r| r.info);
        self.pending_preferences.remove(&uid);
        let (notifications, migrations_started) = self
            .game_manager
            .disconnect_player(uid, now_secs)
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        self.refresh_player_sessions();
        self.ensure_private_session_passwords(None);
        self.deliver_to_peers(&notifications, None);
        self.emit_session_diff(&before, now_secs);
        if let Some(info) = removed_info {
            self.emit_activity(ActivityEvent::PlayerLeftServer {
                uid,
                display_name: info.display_name,
                online_players: self.online_count(),
                at_unix: now_secs,
            });
        }
        Ok((notifications, migrations_started))
    }

    /// Advances host migration safety timers and delivers forced completions to peers.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if building timeout notifications fails.
    pub fn tick_migrations(
        &mut self,
        now_secs: i64,
    ) -> Result<Vec<TargetedNotification>, ServerError> {
        let notifications = self
            .game_manager
            .tick_migrations(now_secs)
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        self.ensure_private_session_passwords(None);
        self.deliver_to_peers(&notifications, None);
        Ok(notifications)
    }

    /// Validates and persists a player's JPEG avatar, updating `ByteVault` and known profiles.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] on invalid/oversized JPEG data or
    /// [`ServerError::Io`] / [`ServerError::Internal`] on storage failure.
    pub fn store_player_avatar(
        &mut self,
        uid: i64,
        jpeg_bytes: Vec<u8>,
    ) -> Result<String, ServerError> {
        validate_avatar_jpeg(&jpeg_bytes)?;
        let digest = if let Some(store) = &self.profile_store {
            store.save_avatar(uid, &jpeg_bytes)?
        } else {
            super::store::sha256_hex(&jpeg_bytes)
        };
        self.bytevault
            .set_picture(uid, jpeg_bytes)
            .map_err(|err| ServerError::Internal(err.to_string()))?;

        if let Some(online) = self.online_players.get_mut(&uid) {
            online.info.has_avatar = true;
            online.info.avatar_sha256 = Some(digest.clone());
        }
        if let Some(profile) = self.known_profiles.get_mut(&uid) {
            profile.avatar_sha256 = Some(digest.clone());
        }
        self.persist_profiles_best_effort();
        Ok(digest)
    }

    /// Removes a player's avatar from `ByteVault`, deletes any stored JPEG file, clears
    /// cached avatar metadata, and persists `known_players.json`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Io`] if deleting the stored avatar file fails unexpectedly.
    pub fn remove_player_avatar(&mut self, uid: i64) -> Result<bool, ServerError> {
        let mut removed = self.bytevault.picture(uid).is_some();
        self.bytevault.remove_picture(uid);
        if let Some(store) = &self.profile_store {
            removed |= store.delete_avatar(uid)?;
        }
        if let Some(online) = self.online_players.get_mut(&uid) {
            removed |= online.info.has_avatar || online.info.avatar_sha256.is_some();
            online.info.has_avatar = false;
            online.info.avatar_sha256 = None;
        }
        if let Some(profile) = self.known_profiles.get_mut(&uid) {
            removed |= profile.avatar_sha256.is_some();
            profile.avatar_sha256 = None;
        }
        if removed {
            self.persist_profiles_best_effort();
        }
        Ok(removed)
    }

    /// Replaces or deletes the avatar for the peer identified by `persona_id` (falling
    /// back to `peer_slot_identities`). Returns `(ok, has_avatar)`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] when avatar validation or disk persistence fails.
    pub fn update_avatar_for_peer(
        &mut self,
        peer_slot: u16,
        persona_id: Option<i64>,
        avatar_bytes: Option<Vec<u8>>,
    ) -> Result<(bool, bool), ServerError> {
        let target =
            persona_id.or_else(|| self.peer_slot_identities.get(&peer_slot).copied().flatten());
        let Some(uid) = target else {
            return Ok((false, false));
        };
        if let Some(bytes) = avatar_bytes {
            let _ = self.store_player_avatar(uid, bytes)?;
            Ok((true, true))
        } else {
            let _ = self.remove_player_avatar(uid)?;
            Ok((true, false))
        }
    }

    /// Returns a cloned `ByteVault` snapshot so HTTP-over-TLS I/O never blocks the lobby mutex.
    #[must_use]
    pub fn bytevault_snapshot(&self) -> ByteVaultServerState {
        self.bytevault.clone()
    }

    /// Merges any `Pictures/<uid>` uploads produced by a `ByteVault` HTTP session back into
    /// the lobby (validating and persisting them to disk).
    pub fn sync_bytevault_uploads(&mut self, served: &ByteVaultServerState) {
        let mut uploaded: Vec<(i64, Vec<u8>)> = Vec::new();
        for ((_ctx, category, record_name), record) in served.written_records() {
            if category == PICTURES_CATEGORY
                && let Ok(uid) = record_name.parse::<i64>()
                && self.bytevault.picture(uid) != Some(record.body.as_slice())
            {
                uploaded.push((uid, record.body.clone()));
            }
        }
        for (uid, bytes) in uploaded {
            if let Err(err) = self.store_player_avatar(uid, bytes) {
                tracing::warn!(uid, error = %err, "ignored invalid ByteVault avatar upload");
            }
        }
    }

    /// Returns a read-only reference to the shared [`ByteVaultServerState`].
    #[must_use]
    pub const fn bytevault(&self) -> &ByteVaultServerState {
        &self.bytevault
    }

    /// Returns a read-only reference to the shared [`PlayerStatsStore`].
    #[must_use]
    pub const fn stats_store(&self) -> &PlayerStatsStore {
        &self.stats_store
    }

    /// Returns a read-only reference to persisted known player profiles.
    #[must_use]
    pub const fn known_profiles(&self) -> &BTreeMap<i64, KnownPlayerProfile> {
        &self.known_profiles
    }

    /// Returns a read-only reference to the underlying [`GameManagerEngine`].
    #[must_use]
    pub const fn game_manager(&self) -> &GameManagerEngine {
        &self.game_manager
    }

    /// Lists all active public sessions for the in-app session browser.
    #[must_use]
    pub fn list_public_sessions(&self) -> Vec<SessionSummary> {
        self.build_session_summaries(true, None)
    }

    /// Lists all active sessions (public and private) without disclosing any host password.
    #[must_use]
    pub fn list_all_sessions(&self) -> Vec<SessionSummary> {
        self.build_session_summaries(false, None)
    }

    /// Lists all active sessions tailored for `peer_slot`, disclosing `host_password`
    /// strictly for private sessions currently hosted by that peer.
    #[must_use]
    pub fn list_all_sessions_for_peer(&self, peer_slot: u16) -> Vec<SessionSummary> {
        let requester_uid = self.resolve_uid_for_peer_slot(peer_slot);
        self.build_session_summaries(false, requester_uid)
    }

    /// Returns `true` when `gid` currently has a password secret stored on the server.
    #[must_use]
    pub fn is_session_password_protected(&self, gid: i64) -> bool {
        self.session_passwords.contains_key(&gid)
    }

    /// Validates private-session password rules before storing a one-shot join preference.
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string when creating a private session without a valid
    /// password, joining a missing session, or joining a private session with a missing or
    /// incorrect password.
    pub fn set_join_preference_validated_for_peer(
        &mut self,
        peer_slot: u16,
        persona_id: Option<i64>,
        preference: SessionJoinPreference,
        options: SessionCreationOptions,
    ) -> Result<bool, String> {
        match preference {
            SessionJoinPreference::CreateNewPrivate => {
                let raw = options
                    .session_password
                    .as_deref()
                    .filter(|p| !p.trim().is_empty())
                    .ok_or_else(|| {
                        "Please enter a password to create a private session.".to_owned()
                    })?;
                validate_password(raw).map_err(|err| format!("Invalid session password: {err}"))?;
            }
            SessionJoinPreference::JoinSession(gid) => {
                let Some(game) = self.game_manager.game(gid) else {
                    return Err(format!("Session #{gid} is no longer active."));
                };
                if !game.is_public() {
                    let raw = options
                        .session_password
                        .as_deref()
                        .filter(|p| !p.trim().is_empty())
                        .ok_or_else(|| "Please enter the session password.".to_owned())?;
                    if !self.verify_private_session_password(gid, raw) {
                        return Err("Incorrect session password.".to_owned());
                    }
                }
            }
            SessionJoinPreference::Auto | SessionJoinPreference::CreateNewPublic => {}
        }
        Ok(self.set_join_preference_with_options_for_peer(
            peer_slot, persona_id, preference, options,
        ))
    }

    /// Updates the password for private session `gid`. Allowed strictly for the current host
    /// (including after host migration).
    ///
    /// # Errors
    ///
    /// Returns a user-safe error string if the session is missing, public, the caller is not
    /// the current host, or the replacement password fails validation.
    pub fn update_private_session_password_for_peer(
        &mut self,
        peer_slot: u16,
        persona_id: Option<i64>,
        gid: i64,
        new_password: &str,
    ) -> Result<(), String> {
        let requester_uid = self.resolve_uid_for_peer_slot(peer_slot).or(persona_id);
        let Some(game) = self.game_manager.game(gid) else {
            return Err(format!("Session #{gid} is no longer active."));
        };
        if game.is_public() {
            return Err("Only private sessions have a password.".to_owned());
        }
        if requester_uid != Some(game.host_uid) {
            return Err("Only the current session host can change the password.".to_owned());
        }
        self.seal_and_store_session_password(gid, new_password)
    }

    fn resolve_uid_for_peer_slot(&self, peer_slot: u16) -> Option<i64> {
        self.online_players
            .iter()
            .find(|(_, rec)| rec.info.peer_slot == Some(peer_slot))
            .map(|(&uid, _)| uid)
            .or_else(|| self.peer_slot_identities.get(&peer_slot).copied().flatten())
            .or_else(|| {
                self.connected_lobby_peers
                    .get(&peer_slot)
                    .and_then(|p| p.persona_id)
            })
    }

    fn seal_and_store_session_password(&mut self, gid: i64, password: &str) -> Result<(), String> {
        if password.trim().is_empty() {
            return Err("Please enter a password.".to_owned());
        }
        validate_password(password).map_err(|err| format!("Invalid session password: {err}"))?;
        let params = if cfg!(test) {
            Argon2Params::fast_for_tests()
        } else {
            Argon2Params::session_default()
        };
        let password_hash =
            hash_password_with_params(password, params).map_err(|err| err.to_string())?;
        let sealed_password =
            encrypt_with_key(&self.session_secret_key, password.as_bytes(), &gid.to_le_bytes())
                .map_err(|err| err.to_string())?;
        self.session_passwords.insert(
            gid,
            PrivateSessionSecret {
                password_hash,
                sealed_password,
            },
        );
        Ok(())
    }

    fn decrypt_session_password_for_host(
        &self,
        gid: i64,
        requester_uid: Option<i64>,
    ) -> Option<String> {
        let game = self.game_manager.game(gid)?;
        if game.is_public() || requester_uid != Some(game.host_uid) {
            return None;
        }
        let secret = self.session_passwords.get(&gid)?;
        let bytes = decrypt_with_key(
            &self.session_secret_key,
            &secret.sealed_password,
            &gid.to_le_bytes(),
        )
        .ok()?;
        String::from_utf8(bytes.to_vec()).ok()
    }

    fn verify_private_session_password(&self, gid: i64, candidate: &str) -> bool {
        let Some(secret) = self.session_passwords.get(&gid) else {
            return false;
        };
        verify_password(candidate, &secret.password_hash).unwrap_or(false)
    }

    fn ensure_private_session_passwords(&mut self, explicit: Option<(i64, String)>) {
        let active_private_gids: BTreeSet<i64> = self
            .game_manager
            .games()
            .filter(|g| !g.is_public())
            .map(|g| g.gid)
            .collect();
        self.session_passwords
            .retain(|gid, _| active_private_gids.contains(gid));

        if let Some((gid, pwd)) = explicit
            && active_private_gids.contains(&gid)
            && let Err(err) = self.seal_and_store_session_password(gid, &pwd)
        {
            tracing::warn!(gid, error = %err, "failed to store explicit private session password");
        }

        let missing: Vec<i64> = active_private_gids
            .into_iter()
            .filter(|gid| !self.session_passwords.contains_key(gid))
            .collect();
        for gid in missing {
            match generate_session_password() {
                Ok(generated) => {
                    if let Err(err) = self.seal_and_store_session_password(gid, &generated) {
                        tracing::warn!(gid, error = %err, "failed to store generated session password");
                    }
                }
                Err(err) => {
                    tracing::warn!(gid, error = %err, "failed to generate private session password");
                }
            }
        }
    }

    /// Builds a complete real-time [`LobbySnapshot`] of players and sessions.
    #[must_use]
    pub fn snapshot(&self) -> LobbySnapshot {
        let mut players: Vec<ConnectedPlayerInfo> = self
            .online_players
            .values()
            .map(|r| r.info.clone())
            .collect();
        for peer in self.connected_lobby_peers.values() {
            if self.lobby_peer_is_in_game(peer) {
                continue;
            }
            players.push(ConnectedPlayerInfo {
                uid: peer.persona_id.unwrap_or(-i64::from(peer.peer_slot)),
                ea_account_id: peer.ea_account_id.clone(),
                persona_id: peer.persona_id,
                display_name: peer.display_name.clone(),
                has_avatar: peer.has_avatar,
                avatar_sha256: peer.avatar_sha256.clone(),
                iroh_endpoint_id: Some(peer.iroh_endpoint_id.clone()),
                route_mode: peer.route_mode,
                peer_slot: Some(peer.peer_slot),
                current_session_gid: None,
                dlc_count: peer.dlc_count,
                connected_at_unix: peer.connected_at_unix,
            });
        }
        let sessions = self.build_session_summaries(false, None);
        LobbySnapshot {
            online_players: self.online_count(),
            server_max_players: self.config.server_max_players,
            active_sessions: u16::try_from(sessions.len()).unwrap_or(u16::MAX),
            players,
            sessions,
        }
    }

    fn handle_game_manager_frame(
        &mut self,
        session: &BlazeSessionState,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<LobbyDispatchOutcome, ServerError> {
        let Some(caller_uid) = session.uid else {
            return Ok(LobbyDispatchOutcome::default());
        };

        let before = self.capture_session_state();
        let (reply, notifications, migrations_started, explicit_pw) = if frame.command
            == CMD_START_MATCHMAKING
        {
            let req = parse_start_matchmaking_request(&frame.payload)
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            // One-shot preference: consumed immediately so in-game `Find new session`
            // reverts cleanly to native `AGAM.GIDL` matchmaking.
            let peer_slot = self
                .online_players
                .get(&caller_uid)
                .and_then(|r| r.info.peer_slot);
            let pref = self
                .pending_preferences
                .remove(&caller_uid)
                .or_else(|| {
                    session
                        .persona_id
                        .and_then(|pid| self.pending_preferences.remove(&pid))
                })
                .or_else(|| {
                    peer_slot.and_then(|slot| self.pending_preferences_by_slot.remove(&slot))
                })
                .unwrap_or_default();
            let options = self
                .pending_creation_options
                .remove(&caller_uid)
                .or_else(|| {
                    session
                        .persona_id
                        .and_then(|pid| self.pending_creation_options.remove(&pid))
                })
                .or_else(|| {
                    peer_slot.and_then(|slot| self.pending_creation_options_by_slot.remove(&slot))
                })
                .unwrap_or_default();
            let (msid, gid, notes) = self
                .game_manager
                .start_matchmaking_with_options(caller_uid, req, pref, &options, now_secs)
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            let explicit_pw = if pref == SessionJoinPreference::CreateNewPrivate {
                options
                    .session_password
                    .as_deref()
                    .filter(|p| !p.trim().is_empty())
                    .map(|p| (gid, p.to_owned()))
            } else {
                None
            };
            let reply = build_start_matchmaking_reply(frame.seq, msid)
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            (Some(reply), notes, Vec::new(), explicit_pw)
        } else {
            let outcome = self
                .game_manager
                .handle_frame(caller_uid, frame, now_secs)
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            (
                outcome.reply,
                outcome.notifications,
                outcome.migrations_started,
                None,
            )
        };

        self.refresh_player_sessions();
        self.ensure_private_session_passwords(explicit_pw);
        let direct_notifications = self.deliver_to_peers(&notifications, Some(caller_uid));
        self.emit_session_diff(&before, now_secs);
        Ok(LobbyDispatchOutcome {
            reply,
            direct_notifications,
            targeted_notifications: notifications,
            migrations_started,
        })
    }

    fn handle_nfs_frame(
        &mut self,
        session: &BlazeSessionState,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<LobbyDispatchOutcome, ServerError> {
        let requester_uid = session.uid.unwrap_or(0);
        let mut allowed_uids: BTreeSet<i64> = self.online_players.keys().copied().collect();
        allowed_uids.insert(requester_uid);
        let ctx = AutologContext {
            requester_uid,
            allowed_uids,
            ..AutologContext::default()
        };
        let lookup_names: BTreeMap<i64, String> = self
            .known_profiles
            .iter()
            .map(|(&uid, p)| (uid, p.display_name.clone()))
            .chain(
                self.online_players
                    .iter()
                    .map(|(&uid, r)| (uid, r.info.display_name.clone())),
            )
            .collect();

        let Some(outcome) =
            NfsAuxiliaryRouter::handle_frame(frame, &mut self.stats_store, &ctx, now_secs, |uid| {
                lookup_names
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| format!("Racer{uid}"))
            })
            .map_err(|err| ServerError::Internal(err.to_string()))?
        else {
            return Ok(LobbyDispatchOutcome::default());
        };

        Ok(LobbyDispatchOutcome {
            reply: Some(outcome.reply),
            direct_notifications: outcome.notifications,
            targeted_notifications: Vec::new(),
            migrations_started: Vec::new(),
        })
    }

    fn take_handshake_meta_and_avatar(
        &mut self,
        uid: i64,
        persona_id: Option<i64>,
    ) -> Option<StoredHandshakeMeta> {
        if let Some(pid) = persona_id
            && pid != uid
            && self.bytevault.picture(uid).is_none()
            && let Some(bytes) = self.bytevault.picture(pid).map(<[u8]>::to_vec)
        {
            let _ = self.store_player_avatar(uid, bytes);
        }
        self.pending_handshakes_by_persona
            .get(&uid)
            .or_else(|| persona_id.and_then(|pid| self.pending_handshakes_by_persona.get(&pid)))
            .cloned()
    }

    #[allow(clippy::too_many_lines)]
    fn sync_authenticated_player(
        &mut self,
        uid: i64,
        session: &BlazeSessionState,
        notify_tx: Option<&mpsc::UnboundedSender<Fire2Frame>>,
        disconnect_tx: Option<&watch::Sender<bool>>,
        now_secs: i64,
    ) {
        let handshake_meta = self.take_handshake_meta_and_avatar(uid, session.persona_id);

        let display_name = session
            .persona
            .clone()
            .unwrap_or_else(|| format!("Racer{uid}"));
        let dlc_count = handshake_meta
            .as_ref()
            .map_or(session.dlc_inventory.owned().len(), |m| {
                m.dlc_count.max(session.dlc_inventory.owned().len())
            });
        let has_avatar = self.bytevault.picture(uid).is_some();
        let existing_profile = self.known_profiles.get(&uid);
        let ea_account_id = handshake_meta
            .as_ref()
            .and_then(|m| m.ea_account_id.clone())
            .or_else(|| existing_profile.and_then(|p| p.ea_account_id.clone()));
        let avatar_sha256 = existing_profile.and_then(|p| p.avatar_sha256.clone());

        let is_new_online = !self.online_players.contains_key(&uid);
        let already_counted_in_lobby = handshake_meta
            .as_ref()
            .is_some_and(|m| self.connected_lobby_peers.contains_key(&m.peer_slot))
            || self.connected_lobby_peers.values().any(|p| {
                p.persona_id == Some(uid)
                    || (session.persona_id.is_some() && p.persona_id == session.persona_id)
            });
        let record = self
            .online_players
            .entry(uid)
            .or_insert_with(|| OnlinePlayerRecord {
                info: ConnectedPlayerInfo {
                    uid,
                    ea_account_id: ea_account_id.clone(),
                    persona_id: session.persona_id,
                    display_name: display_name.clone(),
                    has_avatar,
                    avatar_sha256: avatar_sha256.clone(),
                    iroh_endpoint_id: handshake_meta.as_ref().map(|m| m.iroh_endpoint_id.clone()),
                    route_mode: handshake_meta
                        .as_ref()
                        .map_or(PeerRouteMode::Unknown, |m| m.route_mode),
                    peer_slot: handshake_meta.as_ref().map(|m| m.peer_slot),
                    current_session_gid: None,
                    dlc_count,
                    connected_at_unix: now_secs,
                },
                notify_tx: notify_tx.cloned(),
                disconnect_tx: disconnect_tx.cloned(),
            });
        record.info.display_name.clone_from(&display_name);
        if session.persona_id.is_some() {
            record.info.persona_id = session.persona_id;
        }
        if let Some(meta) = &handshake_meta {
            if meta.ea_account_id.is_some() {
                record.info.ea_account_id.clone_from(&meta.ea_account_id);
            }
            record.info.iroh_endpoint_id = Some(meta.iroh_endpoint_id.clone());
            record.info.route_mode = meta.route_mode;
            record.info.peer_slot = Some(meta.peer_slot);
        }
        record.info.has_avatar = has_avatar;
        record.info.avatar_sha256.clone_from(&avatar_sha256);
        record.info.dlc_count = dlc_count;
        if let Some(tx) = notify_tx {
            record.notify_tx = Some(tx.clone());
        }
        if let Some(tx) = disconnect_tx {
            record.disconnect_tx = Some(tx.clone());
        }
        if is_new_online && !already_counted_in_lobby {
            let online_players = self.online_count();
            self.emit_activity(ActivityEvent::PlayerJoinedServer {
                uid,
                display_name: display_name.clone(),
                online_players,
                at_unix: now_secs,
            });
        }

        self.game_manager
            .register_player(uid, display_name.clone(), session.addr);

        let aliases: Vec<i64> = session.persona_id.into_iter().collect();
        self.blaze_core.register_player(KnownPlayer {
            uid,
            persona: display_name.clone(),
            email: session.email.clone(),
            addr: session.addr,
            aliases,
        });

        let profile = KnownPlayerProfile {
            uid,
            ea_account_id,
            persona_id: session.persona_id,
            display_name,
            avatar_sha256,
            dlc_count,
            last_seen_unix: now_secs,
        };
        if self.known_profiles.get(&uid) != Some(&profile) {
            self.known_profiles.insert(uid, profile);
            self.persist_profiles_best_effort();
        }
    }

    fn refresh_player_sessions(&mut self) {
        for (&uid, record) in &mut self.online_players {
            record.info.current_session_gid = self
                .game_manager
                .player(uid)
                .and_then(|p| p.games.iter().copied().next());
        }
    }

    fn deliver_to_peers(
        &self,
        notifications: &[TargetedNotification],
        direct_caller_uid: Option<i64>,
    ) -> Vec<Fire2Frame> {
        let mut direct = Vec::new();
        for notif in notifications {
            if direct_caller_uid == Some(notif.recipient_uid) {
                direct.push(notif.frame.clone());
                continue;
            }
            if let Some(record) = self.online_players.get(&notif.recipient_uid)
                && let Some(tx) = &record.notify_tx
            {
                let _ = tx.send(notif.frame.clone());
            }
        }
        direct
    }

    fn build_session_summaries(
        &self,
        public_only: bool,
        requester_uid: Option<i64>,
    ) -> Vec<SessionSummary> {
        let mut out = Vec::new();
        for game in self.game_manager.games() {
            let is_public = game.is_public();
            if public_only && !is_public {
                continue;
            }
            let mut players: Vec<SessionPlayerSummary> = game
                .players
                .iter()
                .map(|(&uid, seat)| SessionPlayerSummary {
                    uid,
                    display_name: self.resolve_display_name(uid),
                    slot: seat.slot,
                    is_host: uid == game.host_uid,
                    state: seat.state,
                })
                .collect();
            players.sort_by_key(|p| p.slot);
            let player_count = players.len();
            let host_online = self.online_players.contains_key(&game.host_uid);
            let joinable = host_online
                && !game.migrated
                && game.state.is_joinable()
                && player_count < game.params.max_players;
            let host_password = self.decrypt_session_password_for_host(game.gid, requester_uid);
            out.push(SessionSummary {
                gid: game.gid,
                name: game.params.game_name.clone(),
                is_public,
                host_uid: game.host_uid,
                host_name: self.resolve_display_name(game.host_uid),
                players,
                player_count,
                max_players: game.params.max_players,
                state: game.state,
                migrated: game.migrated,
                joinable,
                host_password,
            });
        }
        out
    }

    fn resolve_display_name(&self, uid: i64) -> String {
        if let Some(online) = self.online_players.get(&uid) {
            return online.info.display_name.clone();
        }
        if let Some(profile) = self.known_profiles.get(&uid) {
            return profile.display_name.clone();
        }
        self.game_manager
            .player(uid)
            .map_or_else(|| format!("Racer{uid}"), |p| p.persona.clone())
    }

    fn persist_profiles_best_effort(&self) {
        if let Some(store) = &self.profile_store
            && let Err(err) = store.save_profiles(&self.known_profiles)
        {
            tracing::warn!(error = %err, "failed to persist lobby known_players.json");
        }
    }

    fn known_ea_id_for_uid(&self, uid: i64) -> Option<String> {
        self.online_players
            .get(&uid)
            .and_then(|r| r.info.ea_account_id.clone())
            .or_else(|| {
                self.known_profiles
                    .get(&uid)
                    .and_then(|p| p.ea_account_id.clone())
            })
    }

    fn expel_player_with_reason(
        &mut self,
        uid: i64,
        reason: PlayerRemovedReason,
        now_secs: i64,
    ) -> Result<(Vec<TargetedNotification>, Vec<i64>), ServerError> {
        let before = self.capture_session_state();
        let removed_record = self.online_players.remove(&uid);
        let disconnect_tx = removed_record
            .as_ref()
            .and_then(|r| r.disconnect_tx.clone());
        self.pending_preferences.remove(&uid);

        let gids: Vec<i64> = self
            .game_manager
            .player(uid)
            .map(|p| p.games.iter().copied().collect())
            .unwrap_or_default();

        let mut notifications = Vec::new();
        let mut migrations_started = Vec::new();
        for gid in gids {
            let (notes, migs) = self
                .game_manager
                .remove_player(gid, uid, reason, now_secs)
                .map_err(|err| ServerError::Internal(err.to_string()))?;
            notifications.extend(notes);
            migrations_started.extend(migs);
        }
        // Mark the underlying GmPlayer offline now that all sessions used the explicit reason.
        let _ = self
            .game_manager
            .disconnect_player(uid, now_secs)
            .map_err(|err| ServerError::Internal(err.to_string()))?;

        self.refresh_player_sessions();
        self.ensure_private_session_passwords(None);
        self.deliver_to_peers(&notifications, None);
        self.emit_session_diff(&before, now_secs);
        if let Some(rec) = removed_record {
            self.emit_activity(ActivityEvent::PlayerLeftServer {
                uid,
                display_name: rec.info.display_name,
                online_players: self.online_count(),
                at_unix: now_secs,
            });
        }
        if let Some(tx) = disconnect_tx {
            let _ = tx.send(true);
        }
        Ok((notifications, migrations_started))
    }

    fn record_moderation_event(&mut self, event: ModerationEvent) {
        if self.moderation_history.len() >= MAX_MODERATION_HISTORY {
            let _ = self.moderation_history.pop_front();
        }
        self.moderation_history.push_back(event.clone());
        let _ = self.moderation_tx.send(event.clone());
        self.emit_activity(ActivityEvent::Moderation(event));
    }

    fn emit_activity(&self, event: ActivityEvent) {
        if let Some(telemetry) = &self.telemetry {
            telemetry.record_activity(event);
        }
    }

    fn capture_session_state(&self) -> BTreeMap<i64, SessionDiffEntry> {
        self.game_manager
            .games()
            .map(|g| {
                (
                    g.gid,
                    SessionDiffEntry {
                        name: g.params.game_name.clone(),
                        is_public: g.is_public(),
                        host_uid: g.host_uid,
                        players: g.players.keys().copied().collect(),
                    },
                )
            })
            .collect()
    }

    fn emit_session_diff(&self, before: &BTreeMap<i64, SessionDiffEntry>, now_secs: i64) {
        if self.telemetry.is_none() {
            return;
        }
        let after = self.capture_session_state();

        for (&gid, curr) in &after {
            let Some(prev) = before.get(&gid) else {
                self.emit_activity(ActivityEvent::SessionCreated {
                    gid,
                    name: curr.name.clone(),
                    is_public: curr.is_public,
                    host_uid: curr.host_uid,
                    host_name: self.resolve_display_name(curr.host_uid),
                    at_unix: now_secs,
                });
                for &uid in &curr.players {
                    self.emit_activity(ActivityEvent::PlayerJoinedSession {
                        uid,
                        display_name: self.resolve_display_name(uid),
                        session_gid: gid,
                        session_players: curr.players.len(),
                        at_unix: now_secs,
                    });
                }
                continue;
            };

            for &uid in curr.players.difference(&prev.players) {
                self.emit_activity(ActivityEvent::PlayerJoinedSession {
                    uid,
                    display_name: self.resolve_display_name(uid),
                    session_gid: gid,
                    session_players: curr.players.len(),
                    at_unix: now_secs,
                });
            }
            for &uid in prev.players.difference(&curr.players) {
                self.emit_activity(ActivityEvent::PlayerLeftSession {
                    uid,
                    display_name: self.resolve_display_name(uid),
                    session_gid: gid,
                    remaining_players: curr.players.len(),
                    at_unix: now_secs,
                });
            }
            if curr.host_uid != prev.host_uid {
                self.emit_activity(ActivityEvent::HostMigrated {
                    gid,
                    old_host_uid: prev.host_uid,
                    new_host_uid: curr.host_uid,
                    new_host_name: self.resolve_display_name(curr.host_uid),
                    at_unix: now_secs,
                });
            }
        }

        for (&gid, prev) in before {
            if !after.contains_key(&gid) {
                for &uid in &prev.players {
                    self.emit_activity(ActivityEvent::PlayerLeftSession {
                        uid,
                        display_name: self.resolve_display_name(uid),
                        session_gid: gid,
                        remaining_players: 0,
                        at_unix: now_secs,
                    });
                }
                self.emit_activity(ActivityEvent::SessionRemoved {
                    gid,
                    name: prev.name.clone(),
                    at_unix: now_secs,
                });
            }
        }
    }
}

struct SessionDiffEntry {
    name: String,
    is_public: bool,
    host_uid: i64,
    players: BTreeSet<i64>,
}
