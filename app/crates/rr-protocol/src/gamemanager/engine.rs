//! Pure, deterministic state machine for `Blaze` `GameManager` (component `4`):
//! `AllDrive` sessions, matchmaking (`AGAM.GIDL` avoid list & voluntary-leave grace),
//! P2P mesh completion ordering, admin list tracking, and host migration with safety timer.

use std::collections::{BTreeMap, BTreeSet};

use super::constants::{
    AdminOperation, CMD_ADD_ADMIN_PLAYER, CMD_ADVANCE_GAME_STATE, CMD_CANCEL_MATCHMAKING,
    CMD_CREATE_GAME, CMD_DESTROY_GAME, CMD_FINALIZE_GAME_CREATION, CMD_LEAVE_GAME_BY_GROUP,
    CMD_REMOVE_ADMIN_PLAYER, CMD_REMOVE_PLAYER, CMD_RESET_DEDICATED_SERVER,
    CMD_SET_GAME_ATTRIBUTES, CMD_SET_GAME_SETTINGS, CMD_SET_PLAYER_CAPACITY, CMD_START_MATCHMAKING,
    CMD_UPDATE_HOST_MIGRATION_STATUS, CMD_UPDATE_MESH_CONNECTION, COMP_GAME_MANAGER,
    DEFAULT_MIGRATION_TIMEOUT_SECS, GameDestructionReason, GameState, HostMigrationType,
    INITIAL_GAME_ID, MatchmakingResult, MeshStatus, PlayerRemovedReason, PlayerState,
    REJOIN_GRACE_SECS, SESSION_MAX_PLAYERS,
};
use super::packets::{
    GameParams, GameSetupReason, GameSetupSnapshot, MeshConnectionUpdate, ReplicatedPlayerInfo,
    StartMatchmakingRequest, build_create_game_reply, build_empty_gm_reply,
    build_notify_admin_list_change, build_notify_game_player_state_change,
    build_notify_game_removed, build_notify_game_setup, build_notify_game_state_change,
    build_notify_host_migration_finished, build_notify_host_migration_start,
    build_notify_platform_host_initialized, build_notify_player_join_completed,
    build_notify_player_joining, build_notify_player_removed, build_start_matchmaking_reply,
    parse_admin_change_request, parse_advance_game_state_request, parse_create_game_params,
    parse_destroy_game_request, parse_host_migration_status_request,
    parse_leave_game_by_group_request, parse_remove_player_request,
    parse_start_matchmaking_request, parse_update_mesh_connection_request,
};
use crate::ProtocolError;
use crate::blaze::common::IpPairAddr;
use crate::blaze::user_sessions::build_notify_user_added;
use crate::fire2::Fire2Frame;

/// Behavioral configuration flags for [`GameManagerEngine`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameManagerConfig {
    /// Emit `NotifyGamePlayerStateChange` (`4/116`) before `NotifyPlayerJoinCompleted` (`4/30`).
    pub player_state_notify: bool,
    /// Migrate host to the lowest-slot remaining player when the host leaves.
    pub host_migration: bool,
    /// Emit `NotifyPlayerRemoved` (`4/40`) for the old host right after `4/70`.
    pub migration_player_removed: bool,
    /// Migration mode advertised in `NotifyHostMigrationStart` (`4/70`).
    pub migration_type: HostMigrationType,
    /// Emit `NotifyPlatformHostInitialized` (`4/71`) when platform migration reports in.
    pub platform_host_init: bool,
    /// Maintain `ADMN` and emit `NotifyAdminListChange` (`4/202`).
    pub admin_tracking: bool,
    /// Allow matchmaking to place players into games that already underwent host migration.
    pub join_migrated_games: bool,
    /// Strictly skip games listed in `CRIT.AGAM.GIDL` even if no alternative session exists.
    pub strict_avoid: bool,
    /// Remove a 2-player game instead of migrating when the host leaves a single player behind.
    pub lone_host_removal: bool,
    /// Duration (seconds) a voluntarily left game is excluded from matchmaking for that player.
    pub rejoin_grace_secs: i64,
    /// Timeout (seconds) before a stalled host migration is forcefully completed.
    pub migration_timeout_secs: i64,
    /// Maximum players allowed per `AllDrive` session (clamped to `1..=SESSION_MAX_PLAYERS`).
    pub max_players_per_session: usize,
}

impl Default for GameManagerConfig {
    fn default() -> Self {
        Self {
            player_state_notify: true,
            host_migration: true,
            migration_player_removed: true,
            migration_type: HostMigrationType::TopologyAndPlatform,
            platform_host_init: true,
            admin_tracking: true,
            join_migrated_games: false,
            strict_avoid: false,
            lone_host_removal: false,
            rejoin_grace_secs: REJOIN_GRACE_SECS,
            migration_timeout_secs: DEFAULT_MIGRATION_TIMEOUT_SECS,
            max_players_per_session: SESSION_MAX_PLAYERS,
        }
    }
}

/// Optional one-shot matchmaking routing hint supplied by the in-app session browser
/// before launching `NFS14.exe`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SessionJoinPreference {
    /// Default native behavior: join the first open public session, or create one if full.
    #[default]
    Auto,
    /// Join a specific public session if it is still joinable and below capacity; else fall back to [`Self::Auto`].
    JoinSession(i64),
    /// Skip existing sessions and create a new public session.
    CreateNewPublic,
    /// Skip existing sessions and create a new private session (excluded from public matchmaking).
    CreateNewPrivate,
}

/// Optional metadata supplied by the in-app session browser when creating a new session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionCreationOptions {
    /// Optional custom display name for the newly created session.
    pub session_name: Option<String>,
    /// Optional password indicator for private sessions (plaintext is never written to attributes).
    pub session_password: Option<String>,
}

/// Online player tracked by [`GameManagerEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmPlayer {
    /// Unique `Blaze` UID.
    pub uid: i64,
    /// Display persona.
    pub persona: String,
    /// Last known network address pair.
    pub addr: IpPairAddr,
    /// Whether the connection is currently active.
    pub online: bool,
    /// Active games containing this player.
    pub games: BTreeSet<i64>,
    /// Next notification sequence ID for this player's connection.
    next_notify_seq: u16,
}

impl GmPlayer {
    fn alloc_notify_seq(&mut self) -> u16 {
        let seq = self.next_notify_seq;
        self.next_notify_seq = self.next_notify_seq.wrapping_add(1);
        seq
    }
}

/// Seat state for one player inside a [`GameSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatedPlayer {
    /// Numeric seat index placed in both `SID` and `CSID`.
    pub slot: usize,
    /// Current connection state.
    pub state: PlayerState,
    /// Unix timestamp (seconds) when the player joined this session.
    pub joined_at: i64,
}

/// Active `AllDrive` game session managed by [`GameManagerEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameSession {
    /// Unique game ID (`GID`).
    pub gid: i64,
    /// Current host UID.
    pub host_uid: i64,
    /// Original creator UID (`OGHI`), preserved across host migrations.
    pub creator_uid: i64,
    /// Session configuration and attributes.
    pub params: GameParams,
    /// Current lifecycle state.
    pub state: GameState,
    /// Players seated in this session keyed by UID.
    pub players: BTreeMap<i64, SeatedPlayer>,
    /// Admin UIDs (`ADMN`).
    pub admins: Vec<i64>,
    /// Old host UID while a host migration is active (`0` otherwise).
    pub migrating_from: i64,
    /// Game state saved prior to migration so it is restored on completion.
    pub pre_migration_state: GameState,
    /// Set to `true` once this session has undergone a host migration.
    pub migrated: bool,
    /// Remaining [`HostMigrationType`] parts awaiting `updateGameHostMigrationStatus` (`4/24`).
    pub migration_pending: BTreeSet<i64>,
    /// Timestamp (seconds) when the current migration started, for safety timeout checks.
    pub migration_started_at: Option<i64>,
}

impl GameSession {
    /// Returns `true` when the session is marked `"Public"`.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.params.is_public()
    }
}

/// Async notification bound for a single recipient `Blaze` UID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetedNotification {
    /// Target player UID.
    pub recipient_uid: i64,
    /// Serialized `Fire2` notification frame with that recipient's sequence number.
    pub frame: Fire2Frame,
}

/// Result of dispatching one `GameManager` RPC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameManagerOutcome {
    /// Synchronous reply frame, if the command is handled by `GameManager`.
    pub reply: Option<Fire2Frame>,
    /// Ordered asynchronous notifications to send after `reply`.
    pub notifications: Vec<TargetedNotification>,
    /// Game IDs whose host migration began during this call.
    pub migrations_started: Vec<i64>,
}

/// In-memory `Blaze` `GameManager` engine.
#[derive(Debug, Clone)]
pub struct GameManagerEngine {
    config: GameManagerConfig,
    players: BTreeMap<i64, GmPlayer>,
    games: BTreeMap<i64, GameSession>,
    left_at: BTreeMap<(i64, i64), i64>,
    next_gid: i64,
    next_msid: i64,
}

impl Default for GameManagerEngine {
    fn default() -> Self {
        Self::new(GameManagerConfig::default())
    }
}

impl GameManagerEngine {
    /// Creates an empty [`GameManagerEngine`] with the provided configuration.
    #[must_use]
    pub const fn new(config: GameManagerConfig) -> Self {
        Self {
            config,
            players: BTreeMap::new(),
            games: BTreeMap::new(),
            left_at: BTreeMap::new(),
            next_gid: INITIAL_GAME_ID,
            next_msid: 1,
        }
    }

    /// Returns the engine configuration.
    #[must_use]
    pub const fn config(&self) -> &GameManagerConfig {
        &self.config
    }

    /// Registers or refreshes an online player session.
    pub fn register_player(&mut self, uid: i64, persona: impl Into<String>, addr: IpPairAddr) {
        let entry = self.players.entry(uid).or_insert_with(|| GmPlayer {
            uid,
            persona: String::new(),
            addr,
            online: true,
            games: BTreeSet::new(),
            next_notify_seq: 0,
        });
        entry.persona = persona.into();
        if addr.has_external_ip() {
            entry.addr = addr;
        }
        entry.online = true;
    }

    /// Updates a player's known address pair when `addr` has a non-zero external IP.
    pub fn update_player_addr(&mut self, uid: i64, addr: IpPairAddr) {
        if addr.has_external_ip()
            && let Some(player) = self.players.get_mut(&uid)
        {
            player.addr = addr;
        }
    }

    /// Updates a player's persona when non-empty.
    pub fn update_player_persona(&mut self, uid: i64, persona: &str) {
        let trimmed = persona.trim();
        if !trimmed.is_empty()
            && let Some(player) = self.players.get_mut(&uid)
        {
            trimmed.clone_into(&mut player.persona);
        }
    }

    /// Returns a reference to an active game session by ID.
    #[must_use]
    pub fn game(&self, gid: i64) -> Option<&GameSession> {
        self.games.get(&gid)
    }

    /// Returns an iterator over all active game sessions.
    pub fn games(&self) -> impl Iterator<Item = &GameSession> {
        self.games.values()
    }

    /// Returns a reference to a registered player by UID.
    #[must_use]
    pub fn player(&self, uid: i64) -> Option<&GmPlayer> {
        self.players.get(&uid)
    }

    /// Sets the state of a game session, returning `true` when found.
    pub fn set_game_state(&mut self, gid: i64, state: GameState) -> bool {
        if let Some(game) = self.games.get_mut(&gid) {
            game.state = state;
            true
        } else {
            false
        }
    }

    /// Returns seconds elapsed since `uid` voluntarily left `gid`, if still inside
    /// the configured rejoin grace period.
    #[must_use]
    pub fn left_ago(&self, uid: i64, gid: i64, now_secs: i64) -> Option<i64> {
        let when = *self.left_at.get(&(uid, gid))?;
        let elapsed = now_secs.saturating_sub(when);
        (elapsed < self.config.rejoin_grace_secs).then_some(elapsed)
    }

    /// Creates a new game hosted by `host_uid` (`createGame` `4/1`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building `NotifyGameSetup` fails.
    pub fn create_game(
        &mut self,
        host_uid: i64,
        params: GameParams,
        now_secs: i64,
    ) -> Result<(i64, Vec<TargetedNotification>), ProtocolError> {
        let gid = self.insert_new_game(host_uid, params, now_secs);
        let snapshot = self.build_snapshot(gid, GameSetupReason::CreateGame)?;
        let note = self.push_game_setup(host_uid, &snapshot)?;
        Ok((gid, vec![note]))
    }

    /// Creates a private/dedicated game (`resetDedicatedServer` `4/25`) using
    /// `REAS` variant `1` (empty `VALU{}`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building `NotifyGameSetup` fails.
    pub fn reset_dedicated_server(
        &mut self,
        host_uid: i64,
        params: GameParams,
        now_secs: i64,
    ) -> Result<(i64, Vec<TargetedNotification>), ProtocolError> {
        let gid = self.insert_new_game(host_uid, params, now_secs);
        let snapshot = self.build_snapshot(gid, GameSetupReason::ResetDedicatedServer)?;
        let note = self.push_game_setup(host_uid, &snapshot)?;
        Ok((gid, vec![note]))
    }

    /// Executes find-or-create matchmaking (`startMatchmaking` `4/13`) with strict
    /// join notification ordering:
    /// - to joiner: `UserAdded` (`0x7802/2`) for each existing player -> `NotifyGameSetup` (`4/20`)
    /// - to existing players: `UserAdded` (`0x7802/2`) for joiner -> `NotifyPlayerJoining` (`4/21`)
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn start_matchmaking(
        &mut self,
        requester_uid: i64,
        request: StartMatchmakingRequest,
        now_secs: i64,
    ) -> Result<(i64, i64, Vec<TargetedNotification>), ProtocolError> {
        self.start_matchmaking_with_preference(
            requester_uid,
            request,
            SessionJoinPreference::Auto,
            now_secs,
        )
    }

    /// Executes find-or-create matchmaking (`startMatchmaking` `4/13`) honoring an optional
    /// one-shot [`SessionJoinPreference`] from the in-app session browser.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn start_matchmaking_with_preference(
        &mut self,
        requester_uid: i64,
        request: StartMatchmakingRequest,
        preference: SessionJoinPreference,
        now_secs: i64,
    ) -> Result<(i64, i64, Vec<TargetedNotification>), ProtocolError> {
        self.start_matchmaking_with_options(
            requester_uid,
            request,
            preference,
            &SessionCreationOptions::default(),
            now_secs,
        )
    }

    /// Executes find-or-create matchmaking (`startMatchmaking` `4/13`) honoring both
    /// [`SessionJoinPreference`] and optional session name/password metadata.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    #[allow(clippy::too_many_lines)]
    pub fn start_matchmaking_with_options(
        &mut self,
        requester_uid: i64,
        mut request: StartMatchmakingRequest,
        preference: SessionJoinPreference,
        options: &SessionCreationOptions,
        now_secs: i64,
    ) -> Result<(i64, i64, Vec<TargetedNotification>), ProtocolError> {
        let msid = self.alloc_msid();
        if let Some(addr) = request.player_addr {
            self.update_player_addr(requester_uid, addr);
        }
        self.update_player_persona(requester_uid, &request.game_params.game_name);

        let avoid: BTreeSet<i64> = request.avoid_game_ids.into_iter().collect();
        let chosen_gid = match preference {
            SessionJoinPreference::Auto => request
                .game_params
                .attributes
                .get("gameMembershipRequirements")
                .is_none_or(|v| v == "Public")
                .then(|| self.find_public_game(requester_uid, &avoid, now_secs))
                .flatten(),
            SessionJoinPreference::JoinSession(target_gid) => {
                if self.games.get(&target_gid).is_some_and(|g| {
                    !g.players.contains_key(&requester_uid)
                        && (self.config.join_migrated_games || !g.migrated)
                        && self.players.get(&g.host_uid).is_some_and(|h| h.online)
                        && g.state.is_joinable()
                        && g.players.len() < g.params.max_players
                }) {
                    Some(target_gid)
                } else {
                    self.find_public_game(requester_uid, &avoid, now_secs)
                }
            }
            SessionJoinPreference::CreateNewPublic => {
                request
                    .game_params
                    .attributes
                    .insert("gameMembershipRequirements".to_owned(), "Public".to_owned());
                apply_optional_session_name(&mut request.game_params.game_name, options);
                None
            }
            SessionJoinPreference::CreateNewPrivate => {
                request.game_params.attributes.insert(
                    "gameMembershipRequirements".to_owned(),
                    "Private".to_owned(),
                );
                if matches!(request.game_params.game_settings, 0 | 287) {
                    request.game_params.game_settings = 276;
                }
                apply_optional_session_name(&mut request.game_params.game_name, options);
                if options
                    .session_password
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty())
                {
                    request
                        .game_params
                        .attributes
                        .insert("sessionPasswordProtected".to_owned(), "1".to_owned());
                }
                None
            }
        };

        let Some(gid) = chosen_gid else {
            let gid = self.insert_new_game(requester_uid, request.game_params, now_secs);
            let reason = GameSetupReason::Matchmaking {
                session_id: msid,
                result: MatchmakingResult::SuccessCreatedGame,
                user_session_id: requester_uid,
            };
            let snapshot = self.build_snapshot(gid, reason)?;
            let note = self.push_game_setup(requester_uid, &snapshot)?;
            return Ok((msid, gid, vec![note]));
        };

        let existing_uids = self.join_game(requester_uid, gid, now_secs);
        let mut notifications = Vec::new();

        // Joiner learns every existing player via `UserAdded` BEFORE `NotifyGameSetup`.
        for other_uid in &existing_uids {
            let (persona, addr) = self.player_identity(*other_uid);
            let seq = self.alloc_notify_seq(requester_uid);
            notifications.push(TargetedNotification {
                recipient_uid: requester_uid,
                frame: build_notify_user_added(seq, *other_uid, &persona, addr)?,
            });
        }
        let reason = GameSetupReason::Matchmaking {
            session_id: msid,
            result: MatchmakingResult::SuccessJoinedExistingGame,
            user_session_id: requester_uid,
        };
        let snapshot = self.build_snapshot(gid, reason)?;
        notifications.push(self.push_game_setup(requester_uid, &snapshot)?);

        // Existing players learn the joiner via `UserAdded` BEFORE `NotifyPlayerJoining`.
        let joiner_info = self.replicated_player(gid, requester_uid)?;
        for other_uid in existing_uids {
            let seq_added = self.alloc_notify_seq(other_uid);
            notifications.push(TargetedNotification {
                recipient_uid: other_uid,
                frame: build_notify_user_added(
                    seq_added,
                    joiner_info.uid,
                    &joiner_info.persona,
                    joiner_info.addr,
                )?,
            });
            let seq_joining = self.alloc_notify_seq(other_uid);
            notifications.push(TargetedNotification {
                recipient_uid: other_uid,
                frame: build_notify_player_joining(seq_joining, gid, &joiner_info)?,
            });
        }

        Ok((msid, gid, notifications))
    }

    /// Processes a `updateMeshConnection` (`4/29`) status update. When the link
    /// between host and joiner transitions to [`MeshStatus::Connected`], emits
    /// `NotifyGamePlayerStateChange` (`4/116`) strictly BEFORE `NotifyPlayerJoinCompleted` (`4/30`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn update_mesh_connection(
        &mut self,
        caller_uid: i64,
        update: MeshConnectionUpdate,
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        if update.status != MeshStatus::Connected {
            return Ok(Vec::new());
        }
        let src_uid = if update.source_uid != 0 {
            update.source_uid
        } else {
            caller_uid
        };
        let tgt_uid = update.target_uid;
        if src_uid == tgt_uid {
            return Ok(Vec::new());
        }

        let Some(game) = self.games.get_mut(&update.game_id) else {
            return Ok(Vec::new());
        };
        let joiner_uid = if src_uid == game.host_uid {
            tgt_uid
        } else if tgt_uid == game.host_uid {
            src_uid
        } else {
            return Ok(Vec::new());
        };

        let Some(seated) = game.players.get_mut(&joiner_uid) else {
            return Ok(Vec::new());
        };
        if seated.state == PlayerState::ActiveConnected {
            return Ok(Vec::new());
        }
        seated.state = PlayerState::ActiveConnected;
        let members: Vec<i64> = game.players.keys().copied().collect();

        let mut notifications = Vec::new();
        if self.config.player_state_notify {
            for recipient_uid in &members {
                let seq = self.alloc_notify_seq(*recipient_uid);
                notifications.push(TargetedNotification {
                    recipient_uid: *recipient_uid,
                    frame: build_notify_game_player_state_change(
                        seq,
                        update.game_id,
                        joiner_uid,
                        PlayerState::ActiveConnected,
                    )?,
                });
            }
        }
        for recipient_uid in members {
            let seq = self.alloc_notify_seq(recipient_uid);
            notifications.push(TargetedNotification {
                recipient_uid,
                frame: build_notify_player_join_completed(seq, update.game_id, joiner_uid)?,
            });
        }

        Ok(notifications)
    }

    /// Removes a player from a game session, triggering host migration if the host
    /// leaves while other players remain.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn remove_player(
        &mut self,
        gid: i64,
        uid: i64,
        reason: PlayerRemovedReason,
        now_secs: i64,
    ) -> Result<(Vec<TargetedNotification>, Vec<i64>), ProtocolError> {
        let Some(game) = self.games.get_mut(&gid) else {
            return Ok((Vec::new(), Vec::new()));
        };
        if game.players.remove(&uid).is_none() {
            return Ok((Vec::new(), Vec::new()));
        }
        if reason.is_voluntary_leave() {
            self.left_at.insert((uid, gid), now_secs);
        }
        if let Some(player) = self.players.get_mut(&uid) {
            player.games.remove(&gid);
        }

        let was_admin = game.admins.contains(&uid);
        if was_admin && self.config.admin_tracking {
            game.admins.retain(|&id| id != uid);
        }

        if game.players.is_empty() {
            self.games.remove(&gid);
            return Ok((Vec::new(), Vec::new()));
        }

        let remaining_uids: Vec<i64> = game.players.keys().copied().collect();
        let leaving_host = uid == game.host_uid;
        let lone_host = self.config.lone_host_removal && remaining_uids.len() == 1;

        if leaving_host && self.config.host_migration && !lone_host {
            let notes = self.start_migration(gid, uid, reason, was_admin, now_secs)?;
            return Ok((notes, vec![gid]));
        }

        if leaving_host {
            self.games.remove(&gid);
            let mut notifications = Vec::with_capacity(remaining_uids.len());
            for recipient_uid in remaining_uids {
                if let Some(player) = self.players.get_mut(&recipient_uid) {
                    player.games.remove(&gid);
                }
                let seq = self.alloc_notify_seq(recipient_uid);
                notifications.push(TargetedNotification {
                    recipient_uid,
                    frame: build_notify_game_removed(seq, gid, GameDestructionReason::HostLeaving)?,
                });
            }
            return Ok((notifications, Vec::new()));
        }

        let host_uid = game.host_uid;
        let mut notifications = Vec::new();
        for recipient_uid in &remaining_uids {
            let seq = self.alloc_notify_seq(*recipient_uid);
            notifications.push(TargetedNotification {
                recipient_uid: *recipient_uid,
                frame: build_notify_player_removed(seq, gid, uid, reason)?,
            });
        }
        if was_admin && self.config.admin_tracking {
            notifications.extend(self.emit_admin_notes(
                gid,
                uid,
                AdminOperation::Removed,
                host_uid,
                &remaining_uids,
            )?);
        }
        Ok((notifications, Vec::new()))
    }

    /// Marks a player offline and removes them from every active game with
    /// [`PlayerRemovedReason::ConnLost`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn disconnect_player(
        &mut self,
        uid: i64,
        now_secs: i64,
    ) -> Result<(Vec<TargetedNotification>, Vec<i64>), ProtocolError> {
        let gids: Vec<i64> = if let Some(player) = self.players.get_mut(&uid) {
            player.online = false;
            player.games.iter().copied().collect()
        } else {
            return Ok((Vec::new(), Vec::new()));
        };

        let mut notifications = Vec::new();
        let mut migrations_started = Vec::new();
        for gid in gids {
            let (notes, migs) =
                self.remove_player(gid, uid, PlayerRemovedReason::ConnLost, now_secs)?;
            notifications.extend(notes);
            migrations_started.extend(migs);
        }
        Ok((notifications, migrations_started))
    }

    /// Removes the caller from `gid` (`destroyGame` `4/2`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn destroy_game(
        &mut self,
        gid: i64,
        caller_uid: i64,
        now_secs: i64,
    ) -> Result<(Vec<TargetedNotification>, Vec<i64>), ProtocolError> {
        self.remove_player(gid, caller_uid, PlayerRemovedReason::PlayerLeft, now_secs)
    }

    /// Updates a game's admin list and broadcasts `NotifyAdminListChange` (`4/202`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn set_admin(
        &mut self,
        gid: i64,
        target_uid: i64,
        added: bool,
        updater_uid: i64,
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        if target_uid == 0 {
            return Ok(Vec::new());
        }
        let Some(game) = self.games.get_mut(&gid) else {
            return Ok(Vec::new());
        };
        if added {
            if !game.admins.contains(&target_uid) {
                game.admins.push(target_uid);
            }
        } else {
            game.admins.retain(|&id| id != target_uid);
        }
        let members: Vec<i64> = game.players.keys().copied().collect();
        let op = if added {
            AdminOperation::Added
        } else {
            AdminOperation::Removed
        };
        self.emit_admin_notes(gid, target_uid, op, updater_uid, &members)
    }

    /// Feeds one `updateGameHostMigrationStatus` (`4/24`) report from the new host.
    /// Returns `(notifications, finished)`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn update_host_migration_status(
        &mut self,
        gid: i64,
        caller_uid: i64,
        migration_type: HostMigrationType,
    ) -> Result<(Vec<TargetedNotification>, bool), ProtocolError> {
        let Some(game) = self.games.get_mut(&gid) else {
            return Ok((Vec::new(), false));
        };
        if game.migrating_from == 0 || game.host_uid != caller_uid {
            return Ok((Vec::new(), false));
        }

        let reported = migration_parts(migration_type);
        let matched: BTreeSet<i64> = game
            .migration_pending
            .intersection(&reported)
            .copied()
            .collect();
        if matched.is_empty() {
            return Ok((Vec::new(), false));
        }

        let emit_platform = matched.contains(&HostMigrationType::Platform.as_i64());
        for part in matched {
            game.migration_pending.remove(&part);
        }
        let done = game.migration_pending.is_empty();

        let mut notifications = Vec::new();
        if emit_platform {
            notifications.extend(self.emit_platform_host_initialized(gid)?);
        }
        if done {
            notifications.extend(self.complete_migration(gid)?);
        }
        Ok((notifications, done))
    }

    /// Checks all migrating sessions against `migration_timeout_secs` and forces
    /// completion for any stalled migration.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn tick_migrations(
        &mut self,
        now_secs: i64,
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        let timed_out: Vec<i64> = self
            .games
            .values()
            .filter(|g| {
                g.migrating_from != 0
                    && g.migration_started_at.is_some_and(|started| {
                        now_secs.saturating_sub(started) >= self.config.migration_timeout_secs
                    })
            })
            .map(|g| g.gid)
            .collect();

        let mut notifications = Vec::new();
        for gid in timed_out {
            notifications.extend(self.force_finish_migration(gid)?);
        }
        Ok(notifications)
    }

    /// Forcefully finishes a running host migration (idempotent safety timer action).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if building notifications fails.
    pub fn force_finish_migration(
        &mut self,
        gid: i64,
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        let need_platform = match self.games.get(&gid) {
            Some(g) if g.migrating_from != 0 => g
                .migration_pending
                .contains(&HostMigrationType::Platform.as_i64()),
            _ => return Ok(Vec::new()),
        };

        let mut notifications = Vec::new();
        if need_platform {
            notifications.extend(self.emit_platform_host_initialized(gid)?);
        }
        notifications.extend(self.complete_migration(gid)?);
        Ok(notifications)
    }

    /// Dispatches one incoming `Blaze` `GameManager` (`component == 4`) RPC frame.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if decoding the request or encoding responses fails.
    pub fn handle_frame(
        &mut self,
        caller_uid: i64,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<GameManagerOutcome, ProtocolError> {
        if frame.component != COMP_GAME_MANAGER {
            return Ok(GameManagerOutcome {
                reply: None,
                notifications: Vec::new(),
                migrations_started: Vec::new(),
            });
        }

        let seq = frame.seq;
        match frame.command {
            CMD_CREATE_GAME | CMD_RESET_DEDICATED_SERVER => {
                self.handle_create_or_reset(caller_uid, frame, now_secs)
            }
            CMD_START_MATCHMAKING => {
                let req = parse_start_matchmaking_request(&frame.payload)?;
                let (msid, _gid, notifications) =
                    self.start_matchmaking(caller_uid, req, now_secs)?;
                Ok(GameManagerOutcome {
                    reply: Some(build_start_matchmaking_reply(seq, msid)?),
                    notifications,
                    migrations_started: Vec::new(),
                })
            }
            CMD_ADVANCE_GAME_STATE => {
                let req = parse_advance_game_state_request(&frame.payload)?;
                let notifications =
                    self.handle_advance_game_state(caller_uid, req.game_id, req.new_state)?;
                Ok(GameManagerOutcome {
                    reply: Some(build_empty_gm_reply(frame.command, seq)),
                    notifications,
                    migrations_started: Vec::new(),
                })
            }
            CMD_UPDATE_MESH_CONNECTION => self.handle_mesh_update(caller_uid, frame),
            CMD_REMOVE_PLAYER | CMD_LEAVE_GAME_BY_GROUP | CMD_DESTROY_GAME => {
                self.handle_leave_or_remove(caller_uid, frame, now_secs)
            }
            CMD_UPDATE_HOST_MIGRATION_STATUS => {
                let req = parse_host_migration_status_request(&frame.payload)?;
                let (notifications, _done) =
                    self.update_host_migration_status(req.game_id, caller_uid, req.migration_type)?;
                Ok(GameManagerOutcome {
                    reply: Some(build_empty_gm_reply(frame.command, seq)),
                    notifications,
                    migrations_started: Vec::new(),
                })
            }
            CMD_ADD_ADMIN_PLAYER | CMD_REMOVE_ADMIN_PLAYER => {
                let req = parse_admin_change_request(&frame.payload)?;
                let added = frame.command == CMD_ADD_ADMIN_PLAYER;
                let notifications =
                    self.set_admin(req.game_id, req.player_id, added, caller_uid)?;
                Ok(GameManagerOutcome {
                    reply: Some(build_empty_gm_reply(frame.command, seq)),
                    notifications,
                    migrations_started: Vec::new(),
                })
            }
            CMD_CANCEL_MATCHMAKING
            | CMD_FINALIZE_GAME_CREATION
            | CMD_SET_GAME_SETTINGS
            | CMD_SET_PLAYER_CAPACITY
            | CMD_SET_GAME_ATTRIBUTES => Ok(GameManagerOutcome {
                reply: Some(build_empty_gm_reply(frame.command, seq)),
                notifications: Vec::new(),
                migrations_started: Vec::new(),
            }),
            _ => Ok(GameManagerOutcome {
                reply: None,
                notifications: Vec::new(),
                migrations_started: Vec::new(),
            }),
        }
    }

    fn handle_create_or_reset(
        &mut self,
        caller_uid: i64,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<GameManagerOutcome, ProtocolError> {
        let params = parse_create_game_params(&frame.payload)?;
        if let Some(addr) = params.host_addr {
            self.update_player_addr(caller_uid, addr);
        }
        self.update_player_persona(caller_uid, &params.game_name);
        let (gid, notifications) = if frame.command == CMD_CREATE_GAME {
            self.create_game(caller_uid, params, now_secs)?
        } else {
            self.reset_dedicated_server(caller_uid, params, now_secs)?
        };
        Ok(GameManagerOutcome {
            reply: Some(build_create_game_reply(frame.seq, gid, frame.command)?),
            notifications,
            migrations_started: Vec::new(),
        })
    }

    fn handle_mesh_update(
        &mut self,
        caller_uid: i64,
        frame: &Fire2Frame,
    ) -> Result<GameManagerOutcome, ProtocolError> {
        let updates = parse_update_mesh_connection_request(&frame.payload)?;
        let mut notifications = Vec::new();
        for update in updates {
            notifications.extend(self.update_mesh_connection(caller_uid, update)?);
        }
        Ok(GameManagerOutcome {
            reply: Some(build_empty_gm_reply(frame.command, frame.seq)),
            notifications,
            migrations_started: Vec::new(),
        })
    }

    fn handle_leave_or_remove(
        &mut self,
        caller_uid: i64,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<GameManagerOutcome, ProtocolError> {
        let (notifications, migrations_started) = match frame.command {
            CMD_REMOVE_PLAYER => {
                let req = parse_remove_player_request(&frame.payload)?;
                let uid = if req.player_id != 0 {
                    req.player_id
                } else {
                    caller_uid
                };
                self.remove_player(req.game_id, uid, req.reason, now_secs)?
            }
            CMD_LEAVE_GAME_BY_GROUP => {
                let req = parse_leave_game_by_group_request(&frame.payload)?;
                let uid = if req.player_id != 0 {
                    req.player_id
                } else {
                    caller_uid
                };
                self.remove_player(req.game_id, uid, req.reason, now_secs)?
            }
            _ => {
                let gid = parse_destroy_game_request(&frame.payload)?;
                self.destroy_game(gid, caller_uid, now_secs)?
            }
        };
        Ok(GameManagerOutcome {
            reply: Some(build_empty_gm_reply(frame.command, frame.seq)),
            notifications,
            migrations_started,
        })
    }

    fn handle_advance_game_state(
        &mut self,
        caller_uid: i64,
        gid: i64,
        state: GameState,
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        let mut recipients = if let Some(game) = self.games.get_mut(&gid) {
            game.state = state;
            game.players.keys().copied().collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if !recipients.contains(&caller_uid) {
            recipients.push(caller_uid);
        }
        let mut notifications = Vec::with_capacity(recipients.len());
        for recipient_uid in recipients {
            let seq = self.alloc_notify_seq(recipient_uid);
            notifications.push(TargetedNotification {
                recipient_uid,
                frame: build_notify_game_state_change(seq, gid, state)?,
            });
        }
        Ok(notifications)
    }

    const fn effective_session_cap(&self) -> usize {
        let cap = self.config.max_players_per_session;
        if cap == 0 {
            1
        } else if cap > SESSION_MAX_PLAYERS {
            SESSION_MAX_PLAYERS
        } else {
            cap
        }
    }

    fn insert_new_game(&mut self, host_uid: i64, mut params: GameParams, now_secs: i64) -> i64 {
        let gid = self.next_gid;
        self.next_gid = self.next_gid.saturating_add(1);

        let capped = params.max_players.clamp(1, self.effective_session_cap());
        params.max_players = capped;
        let cap_sum: i64 = params
            .slot_capacities
            .iter()
            .copied()
            .filter(|&v| v > 0)
            .sum();
        let capped_i64 = i64::try_from(capped).unwrap_or(6);
        if params.slot_capacities.is_empty() || cap_sum > capped_i64 || cap_sum == 0 {
            params.slot_capacities = vec![capped_i64, 0, 0, 0];
        }

        let mut players = BTreeMap::new();
        players.insert(
            host_uid,
            SeatedPlayer {
                slot: 0,
                state: PlayerState::ActiveConnected,
                joined_at: now_secs,
            },
        );
        self.games.insert(
            gid,
            GameSession {
                gid,
                host_uid,
                creator_uid: host_uid,
                params,
                state: GameState::Initializing,
                players,
                admins: vec![host_uid],
                migrating_from: 0,
                pre_migration_state: GameState::Initializing,
                migrated: false,
                migration_pending: BTreeSet::new(),
                migration_started_at: None,
            },
        );
        if let Some(player) = self.players.get_mut(&host_uid) {
            player.games.insert(gid);
        }
        gid
    }

    fn join_game(&mut self, joiner_uid: i64, gid: i64, now_secs: i64) -> Vec<i64> {
        let Some(game) = self.games.get_mut(&gid) else {
            return Vec::new();
        };
        let existing_uids: Vec<i64> = game.players.keys().copied().collect();
        let used_slots: BTreeSet<usize> = game.players.values().map(|p| p.slot).collect();
        let slot = (0..=used_slots.len())
            .find(|candidate| !used_slots.contains(candidate))
            .unwrap_or(used_slots.len());
        game.players.insert(
            joiner_uid,
            SeatedPlayer {
                slot,
                state: PlayerState::ActiveConnecting,
                joined_at: now_secs,
            },
        );
        if let Some(player) = self.players.get_mut(&joiner_uid) {
            player.games.insert(gid);
        }
        existing_uids
    }

    fn is_joinable_game(
        &self,
        game: &GameSession,
        uid: i64,
        now_secs: i64,
        honor_rejoin_grace: bool,
    ) -> bool {
        game.is_public()
            && !game.players.contains_key(&uid)
            && (self.config.join_migrated_games || !game.migrated)
            && self.players.get(&game.host_uid).is_some_and(|h| h.online)
            && game.state.is_joinable()
            && game.players.len() < game.params.max_players
            && (!honor_rejoin_grace || self.left_ago(uid, game.gid, now_secs).is_none())
    }

    fn find_public_game(&self, uid: i64, avoid: &BTreeSet<i64>, now_secs: i64) -> Option<i64> {
        let joinable: Vec<i64> = self
            .games
            .values()
            .filter(|game| self.is_joinable_game(game, uid, now_secs, true))
            .map(|game| game.gid)
            .collect();

        if let Some(&preferred) = joinable.iter().find(|gid| !avoid.contains(gid)) {
            return Some(preferred);
        }
        if self.config.strict_avoid {
            None
        } else {
            joinable.first().copied()
        }
    }

    fn start_migration(
        &mut self,
        gid: i64,
        old_host_uid: i64,
        reason: PlayerRemovedReason,
        was_admin: bool,
        now_secs: i64,
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        let (new_host_uid, new_host_slot, recipients, promote_admin_op) = {
            let Some(game) = self.games.get_mut(&gid) else {
                return Ok(Vec::new());
            };
            let Some((&new_uid, &new_seated)) =
                game.players.iter().min_by_key(|(_, seat)| seat.slot)
            else {
                return Ok(Vec::new());
            };
            if game.migrating_from == 0 {
                game.pre_migration_state = game.state;
            }
            game.migrating_from = old_host_uid;
            game.migrated = true;
            game.host_uid = new_uid;
            game.state = GameState::Migrating;
            game.migration_pending = migration_parts(self.config.migration_type);
            game.migration_started_at = Some(now_secs);

            let op = if self.config.admin_tracking && !game.admins.contains(&new_uid) {
                game.admins.push(new_uid);
                Some(if was_admin {
                    AdminOperation::Migrated
                } else {
                    AdminOperation::Added
                })
            } else {
                None
            };
            let members: Vec<i64> = game.players.keys().copied().collect();
            (new_uid, new_seated.slot, members, op)
        };

        // Strict ordering: `NotifyHostMigrationStart` (4/70) MUST precede `NotifyPlayerRemoved`
        // (4/40) of the old host to avoid crashing `NFS14.exe`.
        let mut notifications = Vec::new();
        for recipient_uid in &recipients {
            let seq = self.alloc_notify_seq(*recipient_uid);
            notifications.push(TargetedNotification {
                recipient_uid: *recipient_uid,
                frame: build_notify_host_migration_start(
                    seq,
                    gid,
                    new_host_uid,
                    new_host_slot,
                    self.config.migration_type,
                )?,
            });
        }
        if self.config.migration_player_removed {
            for recipient_uid in &recipients {
                let seq = self.alloc_notify_seq(*recipient_uid);
                notifications.push(TargetedNotification {
                    recipient_uid: *recipient_uid,
                    frame: build_notify_player_removed(seq, gid, old_host_uid, reason)?,
                });
            }
        }
        if let Some(op) = promote_admin_op {
            notifications.extend(self.emit_admin_notes(
                gid,
                new_host_uid,
                op,
                old_host_uid,
                &recipients,
            )?);
        }
        if was_admin && self.config.admin_tracking {
            notifications.extend(self.emit_admin_notes(
                gid,
                old_host_uid,
                AdminOperation::Removed,
                new_host_uid,
                &recipients,
            )?);
        }
        Ok(notifications)
    }

    fn emit_platform_host_initialized(
        &mut self,
        gid: i64,
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        if !self.config.platform_host_init {
            return Ok(Vec::new());
        }
        let Some(game) = self.games.get(&gid) else {
            return Ok(Vec::new());
        };
        let Some(seat) = game.players.get(&game.host_uid) else {
            return Ok(Vec::new());
        };
        let host_uid = game.host_uid;
        let host_slot = seat.slot;
        let recipients: Vec<i64> = game.players.keys().copied().collect();

        let mut notifications = Vec::with_capacity(recipients.len());
        for recipient_uid in recipients {
            let seq = self.alloc_notify_seq(recipient_uid);
            notifications.push(TargetedNotification {
                recipient_uid,
                frame: build_notify_platform_host_initialized(seq, gid, host_uid, host_slot)?,
            });
        }
        Ok(notifications)
    }

    fn complete_migration(&mut self, gid: i64) -> Result<Vec<TargetedNotification>, ProtocolError> {
        let recipients = {
            let Some(game) = self.games.get_mut(&gid) else {
                return Ok(Vec::new());
            };
            game.migrating_from = 0;
            game.migration_pending.clear();
            game.migration_started_at = None;
            game.state = game.pre_migration_state;
            game.players.keys().copied().collect::<Vec<_>>()
        };

        let mut notifications = Vec::with_capacity(recipients.len());
        for recipient_uid in recipients {
            let seq = self.alloc_notify_seq(recipient_uid);
            notifications.push(TargetedNotification {
                recipient_uid,
                frame: build_notify_host_migration_finished(seq, gid)?,
            });
        }
        Ok(notifications)
    }

    fn emit_admin_notes(
        &mut self,
        gid: i64,
        admin_uid: i64,
        operation: AdminOperation,
        updater_uid: i64,
        recipients: &[i64],
    ) -> Result<Vec<TargetedNotification>, ProtocolError> {
        let mut notifications = Vec::with_capacity(recipients.len());
        for recipient_uid in recipients {
            let seq = self.alloc_notify_seq(*recipient_uid);
            notifications.push(TargetedNotification {
                recipient_uid: *recipient_uid,
                frame: build_notify_admin_list_change(seq, gid, admin_uid, operation, updater_uid)?,
            });
        }
        Ok(notifications)
    }

    fn build_snapshot(
        &self,
        gid: i64,
        reason: GameSetupReason,
    ) -> Result<GameSetupSnapshot, ProtocolError> {
        let game = self
            .games
            .get(&gid)
            .ok_or_else(|| ProtocolError::TdfEncode(format!("unknown game id {gid}")))?;
        let mut roster: Vec<ReplicatedPlayerInfo> = game
            .players
            .iter()
            .map(|(&uid, seat)| {
                let (persona, addr) = self.player_identity(uid);
                ReplicatedPlayerInfo {
                    uid,
                    persona,
                    slot: seat.slot,
                    state: seat.state,
                    addr,
                    joined_at: seat.joined_at,
                }
            })
            .collect();
        roster.sort_by_key(|player| player.slot);

        let host_entry = roster.iter().find(|player| player.uid == game.host_uid);
        let host_slot = host_entry.map_or(0, |player| player.slot);
        let host_addr = host_entry.map_or_else(IpPairAddr::default, |player| player.addr);
        let admins = if self.config.admin_tracking {
            game.admins.clone()
        } else {
            vec![game.host_uid]
        };

        Ok(GameSetupSnapshot {
            game_id: game.gid,
            host_uid: game.host_uid,
            host_slot,
            creator_uid: game.creator_uid,
            admins,
            state: game.state,
            params: game.params.clone(),
            host_addr,
            roster,
            reason,
        })
    }

    fn push_game_setup(
        &mut self,
        recipient_uid: i64,
        snapshot: &GameSetupSnapshot,
    ) -> Result<TargetedNotification, ProtocolError> {
        let seq = self.alloc_notify_seq(recipient_uid);
        Ok(TargetedNotification {
            recipient_uid,
            frame: build_notify_game_setup(seq, snapshot)?,
        })
    }

    fn replicated_player(&self, gid: i64, uid: i64) -> Result<ReplicatedPlayerInfo, ProtocolError> {
        let game = self
            .games
            .get(&gid)
            .ok_or_else(|| ProtocolError::TdfEncode(format!("unknown game id {gid}")))?;
        let seat = game
            .players
            .get(&uid)
            .ok_or_else(|| ProtocolError::TdfEncode(format!("player {uid} not in game {gid}")))?;
        let (persona, addr) = self.player_identity(uid);
        Ok(ReplicatedPlayerInfo {
            uid,
            persona,
            slot: seat.slot,
            state: seat.state,
            addr,
            joined_at: seat.joined_at,
        })
    }

    fn player_identity(&self, uid: i64) -> (String, IpPairAddr) {
        self.players.get(&uid).map_or_else(
            || (uid.to_string(), IpPairAddr::default()),
            |player| (player.persona.clone(), player.addr),
        )
    }

    fn alloc_notify_seq(&mut self, uid: i64) -> u16 {
        self.players
            .get_mut(&uid)
            .map_or(0, GmPlayer::alloc_notify_seq)
    }

    fn alloc_msid(&mut self) -> i64 {
        let msid = self.next_msid;
        self.next_msid = self.next_msid.saturating_add(1);
        msid
    }
}

fn apply_optional_session_name(target: &mut String, options: &SessionCreationOptions) {
    let Some(raw) = options.session_name.as_deref() else {
        return;
    };
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .take(48)
        .collect();
    if !cleaned.is_empty() {
        *target = cleaned;
    }
}

fn migration_parts(migration_type: HostMigrationType) -> BTreeSet<i64> {
    let mut parts = BTreeSet::new();
    match migration_type {
        HostMigrationType::TopologyAndPlatform => {
            parts.insert(HostMigrationType::Platform.as_i64());
            parts.insert(HostMigrationType::Topology.as_i64());
        }
        other => {
            parts.insert(other.as_i64());
        }
    }
    parts
}
