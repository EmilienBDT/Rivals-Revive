//! `Blaze` `GameManager` component (`4`): `AllDrive` session registry, matchmaking,
//! P2P mesh completion, admin list tracking, and host migration state machine.

pub mod constants;
pub mod engine;
pub mod packets;

pub use constants::{
    AdminOperation, CMD_ADD_ADMIN_PLAYER, CMD_ADVANCE_GAME_STATE, CMD_CANCEL_MATCHMAKING,
    CMD_CREATE_GAME, CMD_DESTROY_GAME, CMD_FINALIZE_GAME_CREATION, CMD_LEAVE_GAME_BY_GROUP,
    CMD_REMOVE_ADMIN_PLAYER, CMD_REMOVE_PLAYER, CMD_RESET_DEDICATED_SERVER,
    CMD_SET_GAME_ATTRIBUTES, CMD_SET_GAME_SETTINGS, CMD_SET_PLAYER_CAPACITY, CMD_START_MATCHMAKING,
    CMD_UPDATE_HOST_MIGRATION_STATUS, CMD_UPDATE_MESH_CONNECTION, COMP_GAME_MANAGER,
    DEFAULT_GAME_NAME, DEFAULT_GAME_SEED, DEFAULT_MAX_PLAYERS, DEFAULT_MIGRATION_TIMEOUT_SECS,
    DEFAULT_TEAM_ID, GAME_SETUP_REASON_DATALESS, GAME_SETUP_REASON_MATCHMAKING,
    GAME_SETUP_REASON_RESET_DEDICATED, GameDestructionReason, GameState, HostMigrationType,
    INITIAL_GAME_ID, JOIN_STATE_JOINED_GAME, MAX_SUPPORTED_PLAYERS, MM_FIT_SCORE,
    MatchmakingResult, MeshStatus, NOTIFY_ADMIN_LIST_CHANGE, NOTIFY_GAME_PLAYER_STATE_CHANGE,
    NOTIFY_GAME_REMOVED, NOTIFY_GAME_SETUP, NOTIFY_GAME_STATE_CHANGE,
    NOTIFY_HOST_MIGRATION_FINISHED, NOTIFY_HOST_MIGRATION_START, NOTIFY_MATCHMAKING_FAILED,
    NOTIFY_PLATFORM_HOST_INITIALIZED, NOTIFY_PLAYER_JOIN_COMPLETED, NOTIFY_PLAYER_JOINING,
    NOTIFY_PLAYER_REMOVED, PlayerRemovedReason, PlayerState, REJOIN_GRACE_SECS,
    SESSION_MAX_PLAYERS, SETUP_CONTEXT_CREATE_GAME, SlotType,
};
pub use engine::{
    GameManagerConfig, GameManagerEngine, GameManagerOutcome, GameSession, GmPlayer, SeatedPlayer,
    SessionCreationOptions, SessionJoinPreference, TargetedNotification,
};
pub use packets::{
    AdminChangeRequest, AdvanceGameStateRequest, GameParams, GameSetupReason, GameSetupSnapshot,
    HostMigrationStatusRequest, LeaveGameByGroupRequest, MeshConnectionUpdate, RemovePlayerRequest,
    ReplicatedPlayerInfo, StartMatchmakingRequest, build_create_game_reply,
    build_default_create_game_reply, build_empty_gm_reply, build_notify_admin_list_change,
    build_notify_game_player_state_change, build_notify_game_removed, build_notify_game_setup,
    build_notify_game_state_change, build_notify_host_migration_finished,
    build_notify_host_migration_start, build_notify_matchmaking_failed,
    build_notify_platform_host_initialized, build_notify_player_join_completed,
    build_notify_player_joining, build_notify_player_removed, build_start_matchmaking_reply,
    parse_admin_change_request, parse_advance_game_state_request, parse_create_game_params,
    parse_destroy_game_request, parse_host_migration_status_request,
    parse_leave_game_by_group_request, parse_remove_player_request,
    parse_start_matchmaking_request, parse_update_mesh_connection_request,
};
