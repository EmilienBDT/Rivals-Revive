//! `Blaze` `GameManager` (component `4`) command IDs, notification IDs, protocol
//! enums, and session defaults extracted from *Need for Speed Rivals* (`NFS14.exe`).

pub use crate::blaze::constants::COMP_GAME_MANAGER;

/// `GameManager.createGame` (`4/1`).
pub const CMD_CREATE_GAME: u16 = 1;
/// `GameManager.destroyGame` (`4/2`).
pub const CMD_DESTROY_GAME: u16 = 2;
/// `GameManager.advanceGameState` (`4/3`).
pub const CMD_ADVANCE_GAME_STATE: u16 = 3;
/// `GameManager.setGameSettings` (`4/4`).
pub const CMD_SET_GAME_SETTINGS: u16 = 4;
/// `GameManager.setPlayerCapacity` (`4/5`).
pub const CMD_SET_PLAYER_CAPACITY: u16 = 5;
/// `GameManager.setGameAttributes` (`4/7`).
pub const CMD_SET_GAME_ATTRIBUTES: u16 = 7;
/// `GameManager.removePlayer` (`4/11`).
pub const CMD_REMOVE_PLAYER: u16 = 11;
/// `GameManager.startMatchmaking` (`4/13`).
pub const CMD_START_MATCHMAKING: u16 = 13;
/// `GameManager.cancelMatchmaking` (`4/14`).
pub const CMD_CANCEL_MATCHMAKING: u16 = 14;
/// `GameManager.finalizeGameCreation` (`4/15`).
pub const CMD_FINALIZE_GAME_CREATION: u16 = 15;
/// `GameManager.leaveGameByGroup` (`4/22`).
pub const CMD_LEAVE_GAME_BY_GROUP: u16 = 22;
/// `GameManager.updateGameHostMigrationStatus` (`4/24`).
pub const CMD_UPDATE_HOST_MIGRATION_STATUS: u16 = 24;
/// `GameManager.resetDedicatedServer` (`4/25`).
pub const CMD_RESET_DEDICATED_SERVER: u16 = 25;
/// `GameManager.updateMeshConnection` (`4/29`).
pub const CMD_UPDATE_MESH_CONNECTION: u16 = 29;
/// `GameManager.addAdminPlayer` (`4/106`).
pub const CMD_ADD_ADMIN_PLAYER: u16 = 106;
/// `GameManager.removeAdminPlayer` (`4/107`).
pub const CMD_REMOVE_ADMIN_PLAYER: u16 = 107;

/// `NotifyMatchmakingFailed` (`4/10`).
pub const NOTIFY_MATCHMAKING_FAILED: u16 = 10;
/// `NotifyGameRemoved` (`4/16`).
pub const NOTIFY_GAME_REMOVED: u16 = 16;
/// `NotifyGameSetup` (`4/20`).
pub const NOTIFY_GAME_SETUP: u16 = 20;
/// `NotifyPlayerJoining` (`4/21`).
pub const NOTIFY_PLAYER_JOINING: u16 = 21;
/// `NotifyPlayerJoinCompleted` (`4/30`).
pub const NOTIFY_PLAYER_JOIN_COMPLETED: u16 = 30;
/// `NotifyPlayerRemoved` (`4/40`).
pub const NOTIFY_PLAYER_REMOVED: u16 = 40;
/// `NotifyHostMigrationFinished` (`4/60`).
pub const NOTIFY_HOST_MIGRATION_FINISHED: u16 = 60;
/// `NotifyHostMigrationStart` (`4/70`).
pub const NOTIFY_HOST_MIGRATION_START: u16 = 70;
/// `NotifyPlatformHostInitialized` (`4/71`).
pub const NOTIFY_PLATFORM_HOST_INITIALIZED: u16 = 71;
/// `NotifyGameStateChange` (`4/100`).
pub const NOTIFY_GAME_STATE_CHANGE: u16 = 100;
/// `NotifyGamePlayerStateChange` (`4/116`).
pub const NOTIFY_GAME_PLAYER_STATE_CHANGE: u16 = 116;
/// `NotifyAdminListChange` (`4/202`).
pub const NOTIFY_ADMIN_LIST_CHANGE: u16 = 202;

/// First dynamically allocated `Blaze` game ID.
pub const INITIAL_GAME_ID: i64 = 0x1000_0001;
/// Strict maximum number of players allowed per `AllDrive` session (matching official servers).
pub const SESSION_MAX_PLAYERS: usize = 6;
/// Default maximum players per session (including host).
pub const DEFAULT_MAX_PLAYERS: usize = SESSION_MAX_PLAYERS;
/// Upper bound of supported players per session (strictly 6).
pub const MAX_SUPPORTED_PLAYERS: usize = SESSION_MAX_PLAYERS;
/// Seconds during which a voluntarily left session is skipped by matchmaking.
pub const REJOIN_GRACE_SECS: i64 = 60;
/// Default safety timeout (seconds) before forcing completion of a stalled host migration.
pub const DEFAULT_MIGRATION_TIMEOUT_SECS: i64 = 15;
/// Fit score reported in `MatchmakingSetupContext` (`FIT` and `MAXF`).
pub const MM_FIT_SCORE: i64 = 100;
/// `JoinState` value indicating the player joined the created game.
pub const JOIN_STATE_JOINED_GAME: i64 = 0;
/// `DatalessSetupContext.DCTX` value for `createGame`.
pub const SETUP_CONTEXT_CREATE_GAME: i64 = 0;
/// `GameSetupReason` union variant for `DatalessSetupContext`.
pub const GAME_SETUP_REASON_DATALESS: u8 = 0;
/// `GameSetupReason` union variant for `ResetDedicatedServerSetupContext`.
pub const GAME_SETUP_REASON_RESET_DEDICATED: u8 = 1;
/// `GameSetupReason` union variant for `MatchmakingSetupContext`.
pub const GAME_SETUP_REASON_MATCHMAKING: u8 = 3;
/// Default seed advertised in `ReplicatedGameData.SEED`.
pub const DEFAULT_GAME_SEED: i64 = 0x5EED;
/// Default fallback team ID observed in `NFS14.exe` requests.
pub const DEFAULT_TEAM_ID: i64 = 65_535;
/// Default game name when the client omits `GNAM`.
pub const DEFAULT_GAME_NAME: &str = "Player";

/// `Blaze` `GameState` enum values observed in `NFS14.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum GameState {
    /// Newly allocated game object.
    NewState = 0,
    /// Initial setup state before players finish connecting.
    Initializing = 1,
    /// Inactive virtual game instance.
    InactiveVirtual = 2,
    /// Session finished and in post-game summary.
    PostGame = 4,
    /// Host migration currently in progress.
    Migrating = 5,
    /// Session is being torn down.
    Destructing = 6,
    /// Dedicated game ready to be reset.
    Resetable = 7,
    /// Pre-game lobby state (joinable by matchmaking).
    PreGame = 130,
    /// Active `AllDrive` gameplay (joinable by matchmaking).
    InGame = 131,
}

impl GameState {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`GameState`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::NewState),
            1 => Some(Self::Initializing),
            2 => Some(Self::InactiveVirtual),
            4 => Some(Self::PostGame),
            5 => Some(Self::Migrating),
            6 => Some(Self::Destructing),
            7 => Some(Self::Resetable),
            130 => Some(Self::PreGame),
            131 => Some(Self::InGame),
            _ => None,
        }
    }

    /// Returns `true` when matchmaking may place players into a game in this state.
    #[must_use]
    pub const fn is_joinable(self) -> bool {
        matches!(self, Self::PreGame | Self::InGame)
    }
}

/// `Blaze` `PlayerState` enum values observed in `NFS14.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum PlayerState {
    /// Reserved seat prior to joining.
    Reserved = 0,
    /// Waiting in the session queue.
    Queued = 1,
    /// Joining and establishing the P2P mesh connection.
    ActiveConnecting = 2,
    /// Actively migrating to a new host.
    ActiveMigrating = 3,
    /// Fully connected in the session.
    ActiveConnected = 4,
    /// Pending removal by moderation/kick.
    ActiveKickPending = 5,
}

impl PlayerState {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`PlayerState`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Reserved),
            1 => Some(Self::Queued),
            2 => Some(Self::ActiveConnecting),
            3 => Some(Self::ActiveMigrating),
            4 => Some(Self::ActiveConnected),
            5 => Some(Self::ActiveKickPending),
            _ => None,
        }
    }
}

/// `Blaze` `SlotType` enum values (distinct from numeric slot index `SID`/`CSID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum SlotType {
    /// Public participant slot.
    PublicParticipant = 0,
    /// Private participant slot.
    PrivateParticipant = 1,
    /// Public spectator slot.
    PublicSpectator = 2,
    /// Private spectator slot.
    PrivateSpectator = 3,
}

impl SlotType {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`SlotType`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::PublicParticipant),
            1 => Some(Self::PrivateParticipant),
            2 => Some(Self::PublicSpectator),
            3 => Some(Self::PrivateSpectator),
            _ => None,
        }
    }
}

/// `Blaze` `MatchmakingResult` enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum MatchmakingResult {
    /// No joinable session found; created a new game hosted by the requester.
    SuccessCreatedGame = 0,
    /// Joined a newly created game.
    SuccessJoinedNewGame = 1,
    /// Joined an existing public game.
    SuccessJoinedExistingGame = 2,
    /// Matchmaking session expired before finding/creating a game.
    SessionTimedOut = 3,
    /// Requester cancelled matchmaking.
    SessionCanceled = 4,
    /// Matchmaking session was terminated by the server.
    SessionTerminated = 5,
    /// Setting up the matched game failed.
    SessionErrorGameSetupFailed = 6,
}

impl MatchmakingResult {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`MatchmakingResult`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::SuccessCreatedGame),
            1 => Some(Self::SuccessJoinedNewGame),
            2 => Some(Self::SuccessJoinedExistingGame),
            3 => Some(Self::SessionTimedOut),
            4 => Some(Self::SessionCanceled),
            5 => Some(Self::SessionTerminated),
            6 => Some(Self::SessionErrorGameSetupFailed),
            _ => None,
        }
    }
}

/// `Blaze` `PlayerRemovedReason` enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum PlayerRemovedReason {
    /// Join handshake timed out.
    JoinTimeout = 0,
    /// Unexpected peer connection drop (does not trigger voluntary rejoin grace).
    ConnLost = 1,
    /// Connection to the `Blaze` server was lost.
    BlazeServerConnLost = 2,
    /// Underlying game was destroyed.
    GameDestroyed = 4,
    /// Game session ended normally.
    GameEnded = 5,
    /// Player voluntarily left the game (starts rejoin grace window).
    PlayerLeft = 6,
    /// Player voluntarily left via group (`Find new session`, starts rejoin grace window).
    GroupLeft = 7,
    /// Player was kicked by the host/moderator.
    PlayerKicked = 8,
}

impl PlayerRemovedReason {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`PlayerRemovedReason`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::JoinTimeout),
            1 => Some(Self::ConnLost),
            2 => Some(Self::BlazeServerConnLost),
            4 => Some(Self::GameDestroyed),
            5 => Some(Self::GameEnded),
            6 => Some(Self::PlayerLeft),
            7 => Some(Self::GroupLeft),
            8 => Some(Self::PlayerKicked),
            _ => None,
        }
    }

    /// Returns `true` when this departure was voluntary and should start the rejoin grace timer.
    #[must_use]
    pub const fn is_voluntary_leave(self) -> bool {
        matches!(self, Self::PlayerLeft | Self::GroupLeft)
    }
}

/// `Blaze` `GameDestructionReason` enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum GameDestructionReason {
    /// Server is shutting down the game.
    SysGameEnding = 0,
    /// The game host left and no migration took place.
    HostLeaving = 3,
    /// The local player left the game.
    LocalPlayerLeaving = 6,
}

impl GameDestructionReason {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`GameDestructionReason`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::SysGameEnding),
            3 => Some(Self::HostLeaving),
            6 => Some(Self::LocalPlayerLeaving),
            _ => None,
        }
    }
}

/// `Blaze` `PlayerNetConnectionStatus` enum values for `updateMeshConnection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum MeshStatus {
    /// Mesh link disconnected.
    Disconnected = 0,
    /// Mesh link handshake in progress.
    Establishing = 1,
    /// Mesh link established.
    Connected = 2,
}

impl MeshStatus {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`MeshStatus`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Disconnected),
            1 => Some(Self::Establishing),
            2 => Some(Self::Connected),
            _ => None,
        }
    }
}

/// `Blaze` `HostMigrationType` enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum HostMigrationType {
    /// Migrate the P2P topology host only.
    Topology = 0,
    /// Migrate the platform/owner host only.
    Platform = 1,
    /// Migrate both topology and platform host (default for `NFS14.exe`).
    TopologyAndPlatform = 2,
}

impl HostMigrationType {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into a [`HostMigrationType`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Topology),
            1 => Some(Self::Platform),
            2 => Some(Self::TopologyAndPlatform),
            _ => None,
        }
    }
}

/// `Blaze` `UpdateAdminListOperation` enum values for `NotifyAdminListChange` (`4/202`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum AdminOperation {
    /// Admin added to the game's admin list.
    Added = 0,
    /// Admin removed from the game's admin list.
    Removed = 1,
    /// Admin ownership migrated to another player.
    Migrated = 2,
}

impl AdminOperation {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Converts a raw `TDF` integer into an [`AdminOperation`].
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Added),
            1 => Some(Self::Removed),
            2 => Some(Self::Migrated),
            _ => None,
        }
    }
}
