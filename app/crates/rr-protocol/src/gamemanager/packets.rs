//! `TDF` request parsers and reply/notification builders for `Blaze` `GameManager`
//! (component `4`). All emitted structs keep tags strictly sorted in ascending order.

use std::collections::BTreeMap;

use super::constants::{
    AdminOperation, CMD_CREATE_GAME, CMD_START_MATCHMAKING, COMP_GAME_MANAGER, DEFAULT_GAME_NAME,
    DEFAULT_GAME_SEED, DEFAULT_MAX_PLAYERS, DEFAULT_TEAM_ID, GAME_SETUP_REASON_DATALESS,
    GAME_SETUP_REASON_MATCHMAKING, GAME_SETUP_REASON_RESET_DEDICATED, GameDestructionReason,
    GameState, HostMigrationType, JOIN_STATE_JOINED_GAME, MM_FIT_SCORE, MatchmakingResult,
    MeshStatus, NOTIFY_ADMIN_LIST_CHANGE, NOTIFY_GAME_PLAYER_STATE_CHANGE, NOTIFY_GAME_REMOVED,
    NOTIFY_GAME_SETUP, NOTIFY_GAME_STATE_CHANGE, NOTIFY_HOST_MIGRATION_FINISHED,
    NOTIFY_HOST_MIGRATION_START, NOTIFY_MATCHMAKING_FAILED, NOTIFY_PLATFORM_HOST_INITIALIZED,
    NOTIFY_PLAYER_JOIN_COMPLETED, NOTIFY_PLAYER_JOINING, NOTIFY_PLAYER_REMOVED,
    PlayerRemovedReason, PlayerState, SETUP_CONTEXT_CREATE_GAME, SlotType,
};
use crate::ProtocolError;
use crate::blaze::common::{IpPairAddr, NETADDR_IP_PAIR, i64_to_ipv4};
use crate::blaze::constants::{DEFAULT_ACCOUNT_LOCALE, DEFAULT_SESSION_BPS};
use crate::fire2::Fire2Frame;
use crate::tdf::{
    TdfField, TdfListItem, TdfValue, TdfWireType, decode_tdf, encode_tdf, find_field, tdf_tag,
};

/// Game session parameters extracted from `createGame`, `resetDedicatedServer`, or
/// `startMatchmaking` and replayed in `NotifyGameSetup` (`4/20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameParams {
    /// Display name (typically the creator's EA persona).
    pub game_name: String,
    /// `GSET` bitmask controlling matchmaking/browsing visibility.
    pub game_settings: i64,
    /// `NTOP` network topology mode.
    pub network_topology: i64,
    /// `PRES` presence mode.
    pub presence_mode: i64,
    /// `VOIP` setting.
    pub voip: i64,
    /// Game version string (`VSTR` / `GVER`).
    pub version_string: String,
    /// Maximum players allowed in the session.
    pub max_players: usize,
    /// Per-slot-type capacity vector (`PCAP` / `CAP`).
    pub slot_capacities: Vec<i64>,
    /// Team identifier list (`TIDS`).
    pub team_ids: Vec<i64>,
    /// Game attributes map (`ATTR`), sorted lexicographically.
    pub attributes: BTreeMap<String, String>,
    /// Optional host network address pair decoded from `HNET` or `PNET`.
    pub host_addr: Option<IpPairAddr>,
}

impl Default for GameParams {
    fn default() -> Self {
        Self {
            game_name: DEFAULT_GAME_NAME.to_owned(),
            game_settings: 0,
            network_topology: 0,
            presence_mode: 1,
            voip: 0,
            version_string: String::new(),
            max_players: DEFAULT_MAX_PLAYERS,
            slot_capacities: vec![i64::try_from(DEFAULT_MAX_PLAYERS).unwrap_or(6), 0, 0, 0],
            team_ids: vec![DEFAULT_TEAM_ID],
            attributes: BTreeMap::new(),
            host_addr: None,
        }
    }
}

impl GameParams {
    /// Returns `true` when `gameMembershipRequirements` marks the session as `"Public"`.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.attributes
            .get("gameMembershipRequirements")
            .is_some_and(|v| v == "Public")
    }
}

/// Decoded `GameManager.startMatchmaking` (`4/13`) request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartMatchmakingRequest {
    /// Matchmaking session mode (`3` = find or create).
    pub mode: i64,
    /// Requested session duration in milliseconds (`DUR`).
    pub duration_ms: i64,
    /// Game parameters derived for the created fallback game.
    pub game_params: GameParams,
    /// Games requested to avoid (`CRIT.AGAM.GIDL`).
    pub avoid_game_ids: Vec<i64>,
    /// Player network endpoint decoded from `PNET`, when non-zero.
    pub player_addr: Option<IpPairAddr>,
}

/// Single connection status update extracted from `updateMeshConnection` (`4/29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshConnectionUpdate {
    /// Target game ID.
    pub game_id: i64,
    /// Source player `Blaze` UID (`0` when inferred from the calling connection).
    pub source_uid: i64,
    /// Target player `Blaze` UID.
    pub target_uid: i64,
    /// Reported connection status.
    pub status: MeshStatus,
}

/// Decoded `GameManager.removePlayer` (`4/11`) request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovePlayerRequest {
    /// Target game ID.
    pub game_id: i64,
    /// Player UID to remove (`0` defaults to the calling session).
    pub player_id: i64,
    /// Removal reason.
    pub reason: PlayerRemovedReason,
}

/// Decoded `GameManager.leaveGameByGroup` (`4/22`) request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaveGameByGroupRequest {
    /// Target game ID.
    pub game_id: i64,
    /// Optional explicit player UID (`0` defaults to the calling session).
    pub player_id: i64,
    /// Removal reason (typically [`PlayerRemovedReason::GroupLeft`]).
    pub reason: PlayerRemovedReason,
}

/// Decoded `GameManager.updateGameHostMigrationStatus` (`4/24`) request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMigrationStatusRequest {
    /// Target game ID.
    pub game_id: i64,
    /// Migration phase reported by the new host (`Platform=1`, then `Topology=0`).
    pub migration_type: HostMigrationType,
}

/// Decoded `addAdminPlayer` (`4/106`) or `removeAdminPlayer` (`4/107`) request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminChangeRequest {
    /// Target game ID.
    pub game_id: i64,
    /// Target player UID.
    pub player_id: i64,
}

/// Decoded `advanceGameState` (`4/3`) request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvanceGameStateRequest {
    /// Target game ID.
    pub game_id: i64,
    /// Requested new [`GameState`].
    pub new_state: GameState,
}

/// Player entry serialized into `ReplicatedGamePlayer` (`PROS` / `PDAT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicatedPlayerInfo {
    /// Player `Blaze` UID.
    pub uid: i64,
    /// Player display persona.
    pub persona: String,
    /// Numeric seat index placed in both `SID` and `CSID`.
    pub slot: usize,
    /// Current [`PlayerState`].
    pub state: PlayerState,
    /// Player network address pair (`PNET`).
    pub addr: IpPairAddr,
    /// Timestamp embedded in `TIME` (Unix seconds).
    pub joined_at: i64,
}

/// Discriminated `REAS` context inside `NotifyGameSetup` (`4/20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameSetupReason {
    /// Variant `0`: `createGame` (`DatalessSetupContext`).
    CreateGame,
    /// Variant `1`: `resetDedicatedServer` (empty `VALU{}`).
    ResetDedicatedServer,
    /// Variant `3`: `startMatchmaking` (`MatchmakingSetupContext`).
    Matchmaking {
        /// Matchmaking session ID (`MSID`).
        session_id: i64,
        /// Outcome enum (`RSLT`).
        result: MatchmakingResult,
        /// Requesting user session ID (`USID`).
        user_session_id: i64,
    },
}

/// Complete snapshot used to serialize `NotifyGameSetup` (`4/20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameSetupSnapshot {
    /// Game ID (`GID` / `GSID`).
    pub game_id: i64,
    /// Current host UID (`HSES`, `PHST.HPID`, `THST.HPID`).
    pub host_uid: i64,
    /// Current host numeric seat index (`PHST.CSID`/`HSLT`, `THST.CSID`/`HSLT`).
    pub host_slot: usize,
    /// Original creator UID (`OGHI`), preserved across host migrations.
    pub creator_uid: i64,
    /// Admin UID list (`ADMN`).
    pub admins: Vec<i64>,
    /// Current [`GameState`] (`GSTA`).
    pub state: GameState,
    /// Game parameters.
    pub params: GameParams,
    /// Host network endpoint encoded in `HNET`.
    pub host_addr: IpPairAddr,
    /// Full session roster (`PROS`).
    pub roster: Vec<ReplicatedPlayerInfo>,
    /// Setup reason (`REAS`).
    pub reason: GameSetupReason,
}

fn get_int(fields: &[TdfField], tag: [u8; 4]) -> Option<i64> {
    match find_field(fields, tdf_tag(&tag)) {
        Some(TdfValue::Int(v)) => Some(*v),
        _ => None,
    }
}

fn get_str(fields: &[TdfField], tag: [u8; 4]) -> Option<&str> {
    match find_field(fields, tdf_tag(&tag)) {
        Some(TdfValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_int_list(fields: &[TdfField], tag: [u8; 4]) -> Vec<i64> {
    let Some(TdfValue::List { items, .. }) = find_field(fields, tdf_tag(&tag)) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| match item {
            TdfListItem::Value(TdfValue::Int(v)) => Some(*v),
            _ => None,
        })
        .collect()
}

fn get_str_map(fields: &[TdfField], tag: [u8; 4]) -> BTreeMap<String, String> {
    let Some(TdfValue::Map { entries, .. }) = find_field(fields, tdf_tag(&tag)) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        if let (TdfValue::String(key), TdfValue::String(val)) = (k, v) {
            out.insert(key.clone(), val.clone());
        }
    }
    out
}

fn extract_ip_port(fields: &[TdfField], tag: [u8; 4]) -> Option<(std::net::Ipv4Addr, u16)> {
    let Some(TdfValue::Struct(inner)) = find_field(fields, tdf_tag(&tag)) else {
        return None;
    };
    let ip_raw = get_int(inner, *b"IP  ")?;
    let port_raw = get_int(inner, *b"PORT").unwrap_or(0);
    let port = u16::try_from(port_raw).unwrap_or(0);
    Some((i64_to_ipv4(ip_raw)?, port))
}

fn extract_hnet_addr(fields: &[TdfField]) -> Option<IpPairAddr> {
    let Some(TdfValue::List { items, .. }) = find_field(fields, tdf_tag(b"HNET")) else {
        return None;
    };
    for item in items {
        if let TdfListItem::UnionStruct {
            variant: NETADDR_IP_PAIR,
            fields: addr_fields,
        } = item
        {
            let (external_ip, external_port) = extract_ip_port(addr_fields, *b"EXIP")?;
            let (internal_ip, internal_port) =
                extract_ip_port(addr_fields, *b"INIP").unwrap_or((external_ip, external_port));
            let mac_id = get_int(addr_fields, *b"MACI").unwrap_or(0);
            let addr = IpPairAddr {
                external_ip,
                external_port,
                internal_ip,
                internal_port,
                mac_id,
            };
            if addr.has_external_ip() {
                return Some(addr);
            }
        }
    }
    None
}

fn obj_id_uid(value: Option<&TdfValue>) -> i64 {
    match value {
        Some(TdfValue::ObjectId(_, _, uid)) => *uid,
        _ => 0,
    }
}

/// Parses `createGame` (`4/1`) or `resetDedicatedServer` (`4/25`) parameters.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_create_game_params(payload: &[u8]) -> Result<GameParams, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let slot_capacities = {
        let parsed = get_int_list(&fields, *b"PCAP");
        if parsed.is_empty() {
            vec![i64::try_from(DEFAULT_MAX_PLAYERS).unwrap_or(6), 0, 0, 0]
        } else {
            parsed
        }
    };
    let cap_sum: usize = slot_capacities
        .iter()
        .filter_map(|&v| usize::try_from(v).ok())
        .sum();
    let pmax = get_int(&fields, *b"PMAX")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    // `resetDedicatedServer` sends `PMAX = 0` and stores capacity in `PCAP`.
    let max_players = if pmax > 0 {
        pmax
    } else if cap_sum > 0 {
        cap_sum
    } else {
        DEFAULT_MAX_PLAYERS
    };
    let team_ids = {
        let parsed = get_int_list(&fields, *b"TIDS");
        if parsed.is_empty() {
            vec![DEFAULT_TEAM_ID]
        } else {
            parsed
        }
    };
    let game_name = get_str(&fields, *b"GNAM")
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GAME_NAME)
        .to_owned();

    Ok(GameParams {
        game_name,
        game_settings: get_int(&fields, *b"GSET").unwrap_or(0),
        network_topology: get_int(&fields, *b"NTOP").unwrap_or(0),
        presence_mode: get_int(&fields, *b"PRES").unwrap_or(1),
        voip: get_int(&fields, *b"VOIP").unwrap_or(0),
        version_string: get_str(&fields, *b"VSTR").unwrap_or_default().to_owned(),
        max_players,
        slot_capacities,
        team_ids,
        attributes: get_str_map(&fields, *b"ATTR"),
        host_addr: extract_hnet_addr(&fields),
    })
}

/// Parses `GameManager.startMatchmaking` (`4/13`), including `CRIT.AGAM.GIDL` and
/// `CRIT.RLST` (`gameMembershipRule`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_start_matchmaking_request(
    payload: &[u8],
) -> Result<StartMatchmakingRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let mut attributes = get_str_map(&fields, *b"ATTR");
    let mut avoid_game_ids = Vec::new();

    if let Some(TdfValue::Struct(crit)) = find_field(&fields, tdf_tag(b"CRIT")) {
        if let Some(TdfValue::Struct(agam)) = find_field(crit, tdf_tag(b"AGAM")) {
            avoid_game_ids = get_int_list(agam, *b"GIDL");
        }
        if let Some(TdfValue::List { items, .. }) = find_field(crit, tdf_tag(b"RLST")) {
            for item in items {
                if let TdfListItem::Value(TdfValue::Struct(rule)) = item
                    && get_str(rule, *b"NAME") == Some("gameMembershipRule")
                    && let Some(TdfValue::List { items: vals, .. }) =
                        find_field(rule, tdf_tag(b"VALU"))
                    && let Some(TdfListItem::Value(TdfValue::String(first))) = vals.first()
                {
                    attributes
                        .entry("gameMembershipRequirements".to_owned())
                        .or_insert_with(|| first.clone());
                }
            }
        }
    }

    let max_players = get_int(&fields, *b"PMAX")
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_PLAYERS);
    let team_id = get_int(&fields, *b"TID ").unwrap_or(DEFAULT_TEAM_ID);
    let game_name = get_str(&fields, *b"GNAM")
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GAME_NAME)
        .to_owned();
    let player_addr = find_field(&fields, tdf_tag(b"PNET"))
        .and_then(IpPairAddr::from_union_value)
        .filter(IpPairAddr::has_external_ip);

    let game_params = GameParams {
        game_name,
        game_settings: get_int(&fields, *b"GSET").unwrap_or(0),
        network_topology: get_int(&fields, *b"NTOP").unwrap_or(0),
        presence_mode: get_int(&fields, *b"PRES").unwrap_or(1),
        voip: get_int(&fields, *b"VOIP").unwrap_or(0),
        version_string: get_str(&fields, *b"GVER").unwrap_or_default().to_owned(),
        max_players,
        slot_capacities: vec![i64::try_from(max_players).unwrap_or(6), 0, 0, 0],
        team_ids: vec![team_id],
        attributes,
        host_addr: player_addr,
    };

    Ok(StartMatchmakingRequest {
        mode: get_int(&fields, *b"MODE").unwrap_or(0),
        duration_ms: get_int(&fields, *b"DUR ").unwrap_or(0),
        game_params,
        avoid_game_ids,
        player_addr,
    })
}

/// Parses `GameManager.updateMeshConnection` (`4/29`). Supports both the top-level
/// `{GID, SCG, STAT, TCG}` layout emitted by `NFS14.exe` and optional `TARG` list entries.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_update_mesh_connection_request(
    payload: &[u8],
) -> Result<Vec<MeshConnectionUpdate>, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let game_id = get_int(&fields, *b"GID ").unwrap_or(0);
    let mut updates = Vec::new();

    if let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"TARG")) {
        for item in items {
            if let TdfListItem::Value(TdfValue::Struct(entry)) = item {
                let source_uid = obj_id_uid(find_field(entry, tdf_tag(b"SCG ")));
                let target_uid = {
                    let tcg = obj_id_uid(find_field(entry, tdf_tag(b"TCG ")));
                    if tcg != 0 {
                        tcg
                    } else {
                        get_int(entry, *b"PID ").unwrap_or(0)
                    }
                };
                if let Some(status) = get_int(entry, *b"STAT").and_then(MeshStatus::from_i64) {
                    updates.push(MeshConnectionUpdate {
                        game_id,
                        source_uid,
                        target_uid,
                        status,
                    });
                }
            }
        }
    }

    if updates.is_empty() {
        let source_uid = obj_id_uid(find_field(&fields, tdf_tag(b"SCG ")));
        let target_uid = obj_id_uid(find_field(&fields, tdf_tag(b"TCG ")));
        if let Some(status) = get_int(&fields, *b"STAT").and_then(MeshStatus::from_i64)
            && (source_uid != 0 || target_uid != 0)
        {
            updates.push(MeshConnectionUpdate {
                game_id,
                source_uid,
                target_uid,
                status,
            });
        }
    }

    Ok(updates)
}

/// Parses `GameManager.removePlayer` (`4/11`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_remove_player_request(payload: &[u8]) -> Result<RemovePlayerRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(RemovePlayerRequest {
        game_id: get_int(&fields, *b"GID ").unwrap_or(0),
        player_id: get_int(&fields, *b"PID ").unwrap_or(0),
        reason: get_int(&fields, *b"REAS")
            .and_then(PlayerRemovedReason::from_i64)
            .unwrap_or(PlayerRemovedReason::PlayerLeft),
    })
}

/// Parses `GameManager.leaveGameByGroup` (`4/22`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_leave_game_by_group_request(
    payload: &[u8],
) -> Result<LeaveGameByGroupRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(LeaveGameByGroupRequest {
        game_id: get_int(&fields, *b"GID ").unwrap_or(0),
        player_id: get_int(&fields, *b"PID ").unwrap_or(0),
        reason: get_int(&fields, *b"REAS")
            .and_then(PlayerRemovedReason::from_i64)
            .unwrap_or(PlayerRemovedReason::GroupLeft),
    })
}

/// Parses `GID` from `GameManager.destroyGame` (`4/2`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_destroy_game_request(payload: &[u8]) -> Result<i64, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(get_int(&fields, *b"GID ").unwrap_or(0))
}

/// Parses `GameManager.updateGameHostMigrationStatus` (`4/24`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_host_migration_status_request(
    payload: &[u8],
) -> Result<HostMigrationStatusRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let migration_type = get_int(&fields, *b"MTYP")
        .and_then(HostMigrationType::from_i64)
        .unwrap_or(HostMigrationType::Topology);
    Ok(HostMigrationStatusRequest {
        game_id: get_int(&fields, *b"GID ").unwrap_or(0),
        migration_type,
    })
}

/// Parses `addAdminPlayer` (`4/106`) or `removeAdminPlayer` (`4/107`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_admin_change_request(payload: &[u8]) -> Result<AdminChangeRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(AdminChangeRequest {
        game_id: get_int(&fields, *b"GID ").unwrap_or(0),
        player_id: get_int(&fields, *b"PID ").unwrap_or(0),
    })
}

/// Parses `advanceGameState` (`4/3`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the `TDF` payload is malformed.
pub fn parse_advance_game_state_request(
    payload: &[u8],
) -> Result<AdvanceGameStateRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let new_state = get_int(&fields, *b"GSTA")
        .and_then(GameState::from_i64)
        .unwrap_or(GameState::PreGame);
    Ok(AdvanceGameStateRequest {
        game_id: get_int(&fields, *b"GID ").unwrap_or(0),
        new_state,
    })
}

/// Builds a `CreateGameResponse` reply for `createGame` (`4/1`) or `resetDedicatedServer` (`4/25`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_create_game_reply(
    seq: u16,
    game_id: i64,
    command: u16,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"JGS "), JOIN_STATE_JOINED_GAME),
        TdfField::empty_list(tdf_tag(b"REX "), TdfWireType::Struct),
    ])?;
    Ok(Fire2Frame::reply(COMP_GAME_MANAGER, command, seq, payload))
}

/// Builds an empty `Fire2` reply for `GameManager` acknowledgement RPCs.
#[must_use]
pub const fn build_empty_gm_reply(command: u16, seq: u16) -> Fire2Frame {
    Fire2Frame::reply(COMP_GAME_MANAGER, command, seq, Vec::new())
}

/// Builds `StartMatchmakingResponse` (`4/13`) containing `{ MSID }`.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_start_matchmaking_reply(
    seq: u16,
    session_id: i64,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[TdfField::int(tdf_tag(b"MSID"), session_id)])?;
    Ok(Fire2Frame::reply(
        COMP_GAME_MANAGER,
        CMD_START_MATCHMAKING,
        seq,
        payload,
    ))
}

/// Builds a `CreateGameResponse` shortcut for `CMD_CREATE_GAME` (`4/1`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_default_create_game_reply(
    seq: u16,
    game_id: i64,
) -> Result<Fire2Frame, ProtocolError> {
    build_create_game_reply(seq, game_id, CMD_CREATE_GAME)
}

fn build_replicated_player_fields(game_id: i64, player: &ReplicatedPlayerInfo) -> Vec<TdfField> {
    let slot_num = i64::try_from(player.slot).unwrap_or(0);
    // Seat number goes into both `SID` (`mSlotId`) and `CSID` (`mConnectionSlotId`),
    // while `SLOT` carries the `SlotType` (`PublicParticipant = 0`).
    vec![
        TdfField::int(tdf_tag(b"CONG"), player.uid),
        TdfField::int(tdf_tag(b"CSID"), slot_num),
        TdfField::int(tdf_tag(b"EXID"), 0),
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"JFPS"), 0),
        TdfField::int(tdf_tag(b"LOC "), DEFAULT_ACCOUNT_LOCALE),
        TdfField::string(tdf_tag(b"NAME"), &player.persona),
        TdfField::empty_map(tdf_tag(b"PATT"), TdfWireType::String, TdfWireType::String),
        TdfField::int(tdf_tag(b"PID "), player.uid),
        player.addr.to_union_field(tdf_tag(b"PNET")),
        TdfField::string(tdf_tag(b"ROLE"), ""),
        TdfField::int(tdf_tag(b"SID "), slot_num),
        TdfField::int(tdf_tag(b"SLOT"), SlotType::PublicParticipant.as_i64()),
        TdfField::int(tdf_tag(b"STAT"), player.state.as_i64()),
        TdfField::int(tdf_tag(b"TIDX"), 0),
        TdfField::int(tdf_tag(b"TIME"), player.joined_at),
        TdfField::int(tdf_tag(b"UID "), player.uid),
        TdfField::string(tdf_tag(b"UUID"), ""),
    ]
}

fn build_game_setup_reason_field(reason: GameSetupReason) -> TdfField {
    match reason {
        GameSetupReason::CreateGame => TdfField::union_set(
            tdf_tag(b"REAS"),
            GAME_SETUP_REASON_DATALESS,
            TdfField::structure(
                tdf_tag(b"VALU"),
                vec![TdfField::int(tdf_tag(b"DCTX"), SETUP_CONTEXT_CREATE_GAME)],
            ),
        ),
        GameSetupReason::ResetDedicatedServer => TdfField::union_set(
            tdf_tag(b"REAS"),
            GAME_SETUP_REASON_RESET_DEDICATED,
            TdfField::structure(tdf_tag(b"VALU"), Vec::new()),
        ),
        GameSetupReason::Matchmaking {
            session_id,
            result,
            user_session_id,
        } => TdfField::union_set(
            tdf_tag(b"REAS"),
            GAME_SETUP_REASON_MATCHMAKING,
            TdfField::structure(
                tdf_tag(b"VALU"),
                vec![
                    TdfField::int(tdf_tag(b"FIT "), MM_FIT_SCORE),
                    TdfField::int(tdf_tag(b"MAXF"), MM_FIT_SCORE),
                    TdfField::int(tdf_tag(b"MSID"), session_id),
                    TdfField::int(tdf_tag(b"RSLT"), result.as_i64()),
                    TdfField::int(tdf_tag(b"USID"), user_session_id),
                ],
            ),
        ),
    }
}

/// Builds `NotifyGameSetup` (`4/20`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_game_setup(
    seq: u16,
    snapshot: &GameSetupSnapshot,
) -> Result<Fire2Frame, ProtocolError> {
    let host_slot = i64::try_from(snapshot.host_slot).unwrap_or(0);
    let host_info = vec![
        TdfField::int(tdf_tag(b"CONG"), snapshot.host_uid),
        TdfField::int(tdf_tag(b"CSID"), host_slot),
        TdfField::int(tdf_tag(b"HPID"), snapshot.host_uid),
        TdfField::int(tdf_tag(b"HSLT"), host_slot),
    ];
    let admins: Vec<i64> = if snapshot.admins.is_empty() {
        vec![snapshot.host_uid]
    } else {
        snapshot.admins.clone()
    };
    let attr_entries = snapshot
        .params
        .attributes
        .iter()
        .map(|(k, v)| (TdfValue::String(k.clone()), TdfValue::String(v.clone())))
        .collect();
    let max_cap = i64::try_from(snapshot.params.max_players).unwrap_or(6);
    let game_fields = vec![
        TdfField::list_int(tdf_tag(b"ADMN"), admins),
        TdfField::new(
            tdf_tag(b"ATTR"),
            TdfValue::Map {
                key_type: TdfWireType::String,
                val_type: TdfWireType::String,
                entries: attr_entries,
            },
        ),
        TdfField::list_int(
            tdf_tag(b"CAP "),
            snapshot.params.slot_capacities.iter().copied(),
        ),
        TdfField::int(tdf_tag(b"GID "), snapshot.game_id),
        TdfField::int(tdf_tag(b"GMRG"), 0),
        TdfField::string(tdf_tag(b"GNAM"), &snapshot.params.game_name),
        TdfField::int(tdf_tag(b"GPVH"), 0),
        TdfField::int(tdf_tag(b"GSET"), snapshot.params.game_settings),
        TdfField::int(tdf_tag(b"GSID"), snapshot.game_id),
        TdfField::int(tdf_tag(b"GSTA"), snapshot.state.as_i64()),
        TdfField::string(tdf_tag(b"GTYP"), ""),
        TdfField::string(tdf_tag(b"GURL"), ""),
        snapshot.host_addr.to_hnet_list_field(tdf_tag(b"HNET")),
        TdfField::int(tdf_tag(b"HSES"), snapshot.host_uid),
        TdfField::int(tdf_tag(b"IGNO"), 0),
        TdfField::empty_map(tdf_tag(b"MATR"), TdfWireType::String, TdfWireType::String),
        TdfField::int(tdf_tag(b"MCAP"), max_cap),
        TdfField::structure(
            tdf_tag(b"NQOS"),
            vec![
                TdfField::int(tdf_tag(b"DBPS"), DEFAULT_SESSION_BPS),
                TdfField::int(tdf_tag(b"NATT"), 0),
                TdfField::int(tdf_tag(b"UBPS"), DEFAULT_SESSION_BPS),
            ],
        ),
        TdfField::int(tdf_tag(b"NRES"), 0),
        TdfField::int(tdf_tag(b"NTOP"), snapshot.params.network_topology),
        TdfField::int(tdf_tag(b"OGHI"), snapshot.creator_uid),
        TdfField::string(tdf_tag(b"PGID"), ""),
        TdfField::structure(tdf_tag(b"PHST"), host_info.clone()),
        TdfField::int(tdf_tag(b"PRES"), snapshot.params.presence_mode),
        TdfField::string(tdf_tag(b"PSAS"), "ams"),
        TdfField::int(tdf_tag(b"QCAP"), 0),
        TdfField::int(tdf_tag(b"SEED"), DEFAULT_GAME_SEED),
        TdfField::structure(tdf_tag(b"THST"), host_info),
        TdfField::list_int(tdf_tag(b"TIDS"), snapshot.params.team_ids.iter().copied()),
        TdfField::string(
            tdf_tag(b"UUID"),
            format!("rivals-revive-game-{}", snapshot.game_id),
        ),
        TdfField::int(tdf_tag(b"VOIP"), snapshot.params.voip),
        TdfField::string(tdf_tag(b"VSTR"), &snapshot.params.version_string),
    ];

    let roster_rows = snapshot
        .roster
        .iter()
        .map(|player| build_replicated_player_fields(snapshot.game_id, player))
        .collect();

    let payload = encode_tdf(&[
        TdfField::structure(tdf_tag(b"GAME"), game_fields),
        TdfField::int(tdf_tag(b"LFPJ"), 0),
        TdfField::list_struct(tdf_tag(b"PROS"), roster_rows),
        TdfField::empty_list(tdf_tag(b"QUEU"), TdfWireType::Struct),
        build_game_setup_reason_field(snapshot.reason),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_GAME_SETUP,
        seq,
        payload,
    ))
}

/// Builds `NotifyPlayerJoining` (`4/21`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_player_joining(
    seq: u16,
    game_id: i64,
    player: &ReplicatedPlayerInfo,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::structure(
            tdf_tag(b"PDAT"),
            build_replicated_player_fields(game_id, player),
        ),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_PLAYER_JOINING,
        seq,
        payload,
    ))
}

/// Builds `NotifyGamePlayerStateChange` (`4/116`). Must be sent before
/// `NotifyPlayerJoinCompleted` (`4/30`) when completing a join.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_game_player_state_change(
    seq: u16,
    game_id: i64,
    player_id: i64,
    state: PlayerState,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"PID "), player_id),
        TdfField::int(tdf_tag(b"STAT"), state.as_i64()),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_GAME_PLAYER_STATE_CHANGE,
        seq,
        payload,
    ))
}

/// Builds `NotifyPlayerJoinCompleted` (`4/30`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_player_join_completed(
    seq: u16,
    game_id: i64,
    player_id: i64,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"PID "), player_id),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_PLAYER_JOIN_COMPLETED,
        seq,
        payload,
    ))
}

/// Builds `NotifyPlayerRemoved` (`4/40`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_player_removed(
    seq: u16,
    game_id: i64,
    player_id: i64,
    reason: PlayerRemovedReason,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"CNTX"), 0),
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"LFPJ"), 0),
        TdfField::int(tdf_tag(b"PID "), player_id),
        TdfField::int(tdf_tag(b"REAS"), reason.as_i64()),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_PLAYER_REMOVED,
        seq,
        payload,
    ))
}

/// Builds `NotifyGameRemoved` (`4/16`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_game_removed(
    seq: u16,
    game_id: i64,
    reason: GameDestructionReason,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"REAS"), reason.as_i64()),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_GAME_REMOVED,
        seq,
        payload,
    ))
}

/// Builds `NotifyGameStateChange` (`4/100`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_game_state_change(
    seq: u16,
    game_id: i64,
    state: GameState,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"GSTA"), state.as_i64()),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_GAME_STATE_CHANGE,
        seq,
        payload,
    ))
}

/// Builds `NotifyMatchmakingFailed` (`4/10`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_matchmaking_failed(
    seq: u16,
    session_id: i64,
    user_session_id: i64,
    result: MatchmakingResult,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"MAXF"), MM_FIT_SCORE),
        TdfField::int(tdf_tag(b"MSID"), session_id),
        TdfField::int(tdf_tag(b"RSLT"), result.as_i64()),
        TdfField::int(tdf_tag(b"USID"), user_session_id),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_MATCHMAKING_FAILED,
        seq,
        payload,
    ))
}

/// Builds `NotifyHostMigrationStart` (`4/70`). Here `SLOT` and `CSLT` both hold
/// the new host's numeric seat index. Must precede `NotifyPlayerRemoved` (`4/40`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_host_migration_start(
    seq: u16,
    game_id: i64,
    new_host_uid: i64,
    new_host_slot: usize,
    migration_type: HostMigrationType,
) -> Result<Fire2Frame, ProtocolError> {
    let slot_num = i64::try_from(new_host_slot).unwrap_or(0);
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"CSLT"), slot_num),
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"HOST"), new_host_uid),
        TdfField::int(tdf_tag(b"PMIG"), migration_type.as_i64()),
        TdfField::int(tdf_tag(b"SLOT"), slot_num),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_HOST_MIGRATION_START,
        seq,
        payload,
    ))
}

/// Builds `NotifyPlatformHostInitialized` (`4/71`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_platform_host_initialized(
    seq: u16,
    game_id: i64,
    host_uid: i64,
    host_slot: usize,
) -> Result<Fire2Frame, ProtocolError> {
    let slot_num = i64::try_from(host_slot).unwrap_or(0);
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"BUID"), host_uid),
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"PHID"), host_uid),
        TdfField::int(tdf_tag(b"PHST"), slot_num),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_PLATFORM_HOST_INITIALIZED,
        seq,
        payload,
    ))
}

/// Builds `NotifyHostMigrationFinished` (`4/60`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_host_migration_finished(
    seq: u16,
    game_id: i64,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[TdfField::int(tdf_tag(b"GID "), game_id)])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_HOST_MIGRATION_FINISHED,
        seq,
        payload,
    ))
}

/// Builds `NotifyAdminListChange` (`4/202`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_admin_list_change(
    seq: u16,
    game_id: i64,
    admin_uid: i64,
    operation: AdminOperation,
    updater_uid: i64,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"ALST"), admin_uid),
        TdfField::int(tdf_tag(b"GID "), game_id),
        TdfField::int(tdf_tag(b"OPER"), operation.as_i64()),
        TdfField::int(tdf_tag(b"UID "), updater_uid),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_GAME_MANAGER,
        NOTIFY_ADMIN_LIST_CHANGE,
        seq,
        payload,
    ))
}
