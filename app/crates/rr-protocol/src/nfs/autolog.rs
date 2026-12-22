//! `Stats`, `AssociationLists`, `NFS` `SpeedWalls`, and crash-safe `Autolog`
//! recommendation builders (`<= 60 000`-byte budget, `RECM ⊆ SPWA` invariant,
//! no empty `RECM` rivals, no `Speedlist` recommendations, no unconfirmed rivals).

use std::collections::{BTreeMap, BTreeSet};

use super::constants::{
    CMD_ASSOC_GET_LISTS, CMD_NFS_GET_AUTOLOG_PLAYLIST, CMD_NFS_GET_GEOLOCATION_INFO,
    CMD_NFS_GET_IN_GAME_RECOMMENDATIONS, CMD_NFS_GET_SPECIAL_GUEST_INFO,
    CMD_STATS_GET_KEY_SCOPES_MAP, CMD_STATS_GET_STAT_GROUP, COMP_ASSOCIATION_LISTS, COMP_NFS,
    COMP_STATS, EVENT_RECOMMENDATIONS_PER_RIVAL, NOTIFY_STATS_GET_STATS_ASYNC,
    RECOMMENDATIONS_MAX_PAYLOAD, RECOMMENDATIONS_PER_RIVAL, RecommendationType,
    SPEEDWALL_CATEGORIES, UNNAMED_SPEEDWALL_CATEGORIES, UserRelationType,
    WORLD_SPEEDWALL_CATEGORIES,
};
use super::reporting::{PlayerStatsStore, SpeedWallRow, primary_stat};
use crate::ProtocolError;
use crate::fire2::Fire2Frame;
use crate::tdf::{
    TdfField, TdfListItem, TdfValue, TdfWireType, decode_tdf, encode_tdf, find_field, tdf_tag,
};

/// Single `Autolog` recommendation entry inside `RILI[*].RECM`.
#[derive(Debug, Clone, PartialEq)]
pub struct AutologRecommendation {
    /// Target `SpeedWalls` ID (`SWID`).
    pub swid: i64,
    /// Rival `Blaze` UID (`TABL` / `BLUS.BLIS`).
    pub target_uid: i64,
    /// Rival display persona (`TANA` / `BLUS.PENA`).
    pub target_persona: String,
    /// Recommendation category (`RETY`).
    pub rec_type: RecommendationType,
    /// Rival's row statistics mirrored into `STAF`/`STAI`/`STAS`.
    pub row: SpeedWallRow,
}

/// Rival entry serialized into `InGameRecommendationsResponse.RILI`.
#[derive(Debug, Clone, PartialEq)]
pub struct AutologRival {
    /// Rival `Blaze` UID (`RIBL` / `BLUS.BLIS`).
    pub blaze_id: i64,
    /// Rival display persona (`PENA` / `BLUS.PENA`).
    pub persona: String,
    /// Number of shared walls where the requesting player leads (`PLSC`).
    pub player_score: i64,
    /// Number of shared walls where the rival leads (`RISC`).
    pub rival_score: i64,
    /// Recommendations list (`RECM`). Never emitted empty.
    pub recommendations: Vec<AutologRecommendation>,
}

/// Summary of anti-crash trimming performed when encoding `2050/21`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecommendationsBuildReport {
    /// Number of `SpeedWalls` included in `SPWA`.
    pub walls_sent: usize,
    /// Number of `RECM` entries dropped because their wall did not fit in the payload budget.
    pub recommendations_dropped: usize,
    /// Personas of rivals removed entirely after losing all `RECM` entries.
    pub rivals_dropped: Vec<String>,
}

/// Filtering and payload parameters for `NFS` / `Autolog` / `SpeedWalls` responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutologContext {
    /// Requesting player's `Blaze` UID.
    pub requester_uid: i64,
    /// UIDs visible in this session (typically requester + session mates).
    pub allowed_uids: BTreeSet<i64>,
    /// UIDs whose EA identity is unconfirmed (excluded for everyone else to avoid crashes).
    pub unconfirmed_uids: BTreeSet<i64>,
    /// Country code returned by `NFS.getGeolocationInfo` (`2050/38`).
    pub country: String,
    /// Relation reported for non-local players in `BLUS.URTY`.
    pub rival_relation: UserRelationType,
    /// Maximum encoded `TDF` payload size for `2050/21` (`<= 60_000`).
    pub max_payload: usize,
}

impl Default for AutologContext {
    fn default() -> Self {
        Self {
            requester_uid: 0,
            allowed_uids: BTreeSet::new(),
            unconfirmed_uids: BTreeSet::new(),
            country: "US".to_owned(),
            rival_relation: UserRelationType::Friend,
            max_payload: RECOMMENDATIONS_MAX_PAYLOAD,
        }
    }
}

/// Returns the set of players eligible to appear in `SpeedWalls` and `Autolog` for `ctx`.
/// Unconfirmed identities other than the requester itself are always excluded.
#[must_use]
pub fn eligible_players(ctx: &AutologContext) -> BTreeSet<i64> {
    ctx.allowed_uids
        .iter()
        .copied()
        .filter(|&uid| uid == ctx.requester_uid || !ctx.unconfirmed_uids.contains(&uid))
        .collect()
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

/// Parses `NAME` from `Stats.getStatGroup` (`7/4`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the payload is malformed.
pub fn parse_stat_group_name(payload: &[u8]) -> Result<String, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(get_str(&fields, *b"NAME").unwrap_or_default().to_owned())
}

/// Parses `(VID, NAME, EIDs)` from `Stats.getStatsByGroupAsync` (`7/16`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the payload is malformed.
pub fn parse_stats_async_request(payload: &[u8]) -> Result<(i64, String, Vec<i64>), ProtocolError> {
    let fields = decode_tdf(payload)?;
    let view_id = get_int(&fields, *b"VID ").unwrap_or(0);
    let name = get_str(&fields, *b"NAME").unwrap_or_default().to_owned();
    let entity_ids = match find_field(&fields, tdf_tag(b"EID ")) {
        Some(TdfValue::List { items, .. }) => items
            .iter()
            .filter_map(|item| match item {
                TdfListItem::Value(TdfValue::Int(v)) => Some(*v),
                _ => None,
            })
            .collect(),
        Some(TdfValue::Int(single)) => vec![*single],
        _ => Vec::new(),
    };
    Ok((view_id, name, entity_ids))
}

/// Parses `(BLID, SWIS)` from `NFS.getInGameSpeedWalls` (`2050/20`) or
/// `NFS.getSpecialGuestSpeedWall` (`2050/41`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the payload is malformed.
pub fn parse_speed_walls_request(payload: &[u8]) -> Result<(i64, Vec<i64>), ProtocolError> {
    let fields = decode_tdf(payload)?;
    let blaze_id = get_int(&fields, *b"BLID").unwrap_or(0);
    let swis = match find_field(&fields, tdf_tag(b"SWIS")) {
        Some(TdfValue::List { items, .. }) => items
            .iter()
            .filter_map(|item| match item {
                TdfListItem::Value(TdfValue::Int(v)) => Some(*v),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    Ok((blaze_id, swis))
}

/// Parses `BLID` from `NFS` requests such as `getInGameRecommendations` (`2050/21`)
/// or `getAutologPlaylist` (`2050/29`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the payload is malformed.
pub fn parse_blid_request(payload: &[u8]) -> Result<i64, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(get_int(&fields, *b"BLID").unwrap_or(0))
}

/// Builds `Stats.getKeyScopesMap` (`7/15`) reply with an empty map.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_key_scopes_reply(seq: u16) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[TdfField::empty_map(
        tdf_tag(b"KSIT"),
        TdfWireType::String,
        TdfWireType::Struct,
    )])?;
    Ok(Fire2Frame::reply(
        COMP_STATS,
        CMD_STATS_GET_KEY_SCOPES_MAP,
        seq,
        payload,
    ))
}

/// Builds `Stats.getStatGroup` (`7/4`) reply with an empty `STAT` list.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_stat_group_reply(seq: u16, name: &str) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::string(tdf_tag(b"CNAM"), ""),
        TdfField::string(tdf_tag(b"DESC"), ""),
        TdfField::string(tdf_tag(b"META"), ""),
        TdfField::string(tdf_tag(b"NAME"), name),
        TdfField::empty_list(tdf_tag(b"STAT"), TdfWireType::Struct),
    ])?;
    Ok(Fire2Frame::reply(
        COMP_STATS,
        CMD_STATS_GET_STAT_GROUP,
        seq,
        payload,
    ))
}

/// Builds `Stats` notification `GetStatsAsyncNotification` (`7/0x32`) with `LAST = 1`.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_stats_async_notification(
    seq: u16,
    view_id: i64,
    group_name: &str,
    entity_ids: &[i64],
) -> Result<Fire2Frame, ProtocolError> {
    let entities = entity_ids
        .iter()
        .map(|&eid| {
            vec![
                TdfField::int(tdf_tag(b"EID "), eid),
                TdfField::int(tdf_tag(b"POFF"), 0),
                TdfField::empty_list(tdf_tag(b"STAT"), TdfWireType::String),
            ]
        })
        .collect();
    let payload = encode_tdf(&[
        TdfField::string(tdf_tag(b"GRNM"), group_name),
        TdfField::string(tdf_tag(b"KEY "), ""),
        TdfField::int(tdf_tag(b"LAST"), 1),
        TdfField::structure(
            tdf_tag(b"STS "),
            vec![
                TdfField::empty_list(tdf_tag(b"AGGR"), TdfWireType::Struct),
                TdfField::list_struct(tdf_tag(b"STAT"), entities),
            ],
        ),
        TdfField::int(tdf_tag(b"VID "), view_id),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_STATS,
        NOTIFY_STATS_GET_STATS_ASYNC,
        seq,
        payload,
    ))
}

/// Builds `AssociationLists.getLists` (`25/6`) reply with an empty `LMAP` list.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_get_lists_reply(seq: u16) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[TdfField::empty_list(tdf_tag(b"LMAP"), TdfWireType::Struct)])?;
    Ok(Fire2Frame::reply(
        COMP_ASSOCIATION_LISTS,
        CMD_ASSOC_GET_LISTS,
        seq,
        payload,
    ))
}

/// Builds `NFS.getGeolocationInfo` (`2050/38`) reply.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_geolocation_info_reply(
    seq: u16,
    blaze_id: i64,
    country: &str,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::string(tdf_tag(b"CNTY"), country),
        TdfField::string(tdf_tag(b"CTY "), ""),
        TdfField::int(tdf_tag(b"ID  "), blaze_id),
        TdfField::int(tdf_tag(b"LAT "), 0),
        TdfField::int(tdf_tag(b"LON "), 0),
        TdfField::int(tdf_tag(b"OPT "), 0),
        TdfField::int(tdf_tag(b"OVER"), 0),
        TdfField::string(tdf_tag(b"ST  "), ""),
    ])?;
    Ok(Fire2Frame::reply(
        COMP_NFS,
        CMD_NFS_GET_GEOLOCATION_INFO,
        seq,
        payload,
    ))
}

/// Builds a well-formed empty `NFS.getSpecialGuestInfo` (`2050/39`) reply,
/// preventing `NFS14.exe` from spamming ~700 retry requests per session.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_special_guest_info_reply(seq: u16) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::empty_list(tdf_tag(b"BLIS"), TdfWireType::Int),
        TdfField::string(tdf_tag(b"SPGN"), ""),
        TdfField::int(tdf_tag(b"SPGT"), 0),
        TdfField::string(tdf_tag(b"SPLA"), ""),
        TdfField::empty_map(tdf_tag(b"STAI"), TdfWireType::String, TdfWireType::String),
    ])?;
    Ok(Fire2Frame::reply(
        COMP_NFS,
        CMD_NFS_GET_SPECIAL_GUEST_INFO,
        seq,
        payload,
    ))
}

/// Builds a well-formed empty `NFS.getAutologPlaylist` (`2050/29`) reply carrying
/// both candidate list tags (`PLAY` and `ROWS`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_autolog_playlist_reply(seq: u16, blaze_id: i64) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"BLID"), blaze_id),
        TdfField::empty_list(tdf_tag(b"PLAY"), TdfWireType::Struct),
        TdfField::empty_list(tdf_tag(b"ROWS"), TdfWireType::Struct),
    ])?;
    Ok(Fire2Frame::reply(
        COMP_NFS,
        CMD_NFS_GET_AUTOLOG_PLAYLIST,
        seq,
        payload,
    ))
}

fn map_float_field(tag: [u8; 4], map: &BTreeMap<String, f32>) -> TdfField {
    let entries = map
        .iter()
        .map(|(k, v)| (TdfValue::String(k.clone()), TdfValue::Float(*v)))
        .collect();
    TdfField::new(
        tdf_tag(&tag),
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::Float,
            entries,
        },
    )
}

fn map_int_field(tag: [u8; 4], map: &BTreeMap<String, i64>) -> TdfField {
    let entries = map
        .iter()
        .map(|(k, v)| (TdfValue::String(k.clone()), TdfValue::Int(*v)))
        .collect();
    TdfField::new(
        tdf_tag(&tag),
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::Int,
            entries,
        },
    )
}

fn map_str_field(tag: [u8; 4], map: &BTreeMap<String, String>) -> TdfField {
    let entries = map
        .iter()
        .map(|(k, v)| (TdfValue::String(k.clone()), TdfValue::String(v.clone())))
        .collect();
    TdfField::new(
        tdf_tag(&tag),
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::String,
            entries,
        },
    )
}

fn blaze_user_field(
    tag: [u8; 4],
    blaze_id: i64,
    persona: &str,
    relation: UserRelationType,
) -> TdfField {
    TdfField::structure(
        tdf_tag(&tag),
        vec![
            TdfField::int(tdf_tag(b"BLIS"), blaze_id),
            TdfField::string(tdf_tag(b"PENA"), persona),
            TdfField::int(tdf_tag(b"URTY"), relation.as_i64()),
        ],
    )
}

fn speed_wall_fields(
    swid: i64,
    rows: &[SpeedWallRow],
    local_id: i64,
    rival_relation: UserRelationType,
) -> Vec<TdfField> {
    let row_structs = rows
        .iter()
        .map(|row| {
            let relation = if row.blaze_id == local_id {
                UserRelationType::LocalPlayer
            } else {
                rival_relation
            };
            vec![
                blaze_user_field(*b"BLUS", row.blaze_id, &row.persona, relation),
                map_float_field(*b"STAF", &row.floats),
                map_int_field(*b"STAI", &row.ints),
                map_str_field(*b"STAS", &row.strings),
            ]
        })
        .collect();
    vec![
        TdfField::list_struct(tdf_tag(b"ROWS"), row_structs),
        TdfField::int(tdf_tag(b"SWID"), swid),
    ]
}

/// Builds `NFS.getInGameSpeedWalls` (`2050/20`) or `NFS.getSpecialGuestSpeedWall` (`2050/41`).
/// Emits both `ROWS` and `SPWA` lists because `NFS14.exe` contains both field tables.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_in_game_speed_walls_reply(
    seq: u16,
    command: u16,
    walls: &[(i64, Vec<SpeedWallRow>)],
    local_id: i64,
    rival_relation: UserRelationType,
) -> Result<Fire2Frame, ProtocolError> {
    let items: Vec<Vec<TdfField>> = walls
        .iter()
        .map(|(swid, rows)| speed_wall_fields(*swid, rows, local_id, rival_relation))
        .collect();
    let payload = encode_tdf(&[
        TdfField::list_struct(tdf_tag(b"ROWS"), items.clone()),
        TdfField::list_struct(tdf_tag(b"SPWA"), items),
    ])?;
    Ok(Fire2Frame::reply(COMP_NFS, command, seq, payload))
}

fn recommendation_fields(
    rec: &AutologRecommendation,
    rival_relation: UserRelationType,
) -> Vec<TdfField> {
    let (top, bottom) = rec.rec_type.story_templates();
    let title = rec.rec_type.title_template();
    vec![
        blaze_user_field(
            *b"BLUS",
            rec.target_uid,
            &rec.target_persona,
            rival_relation,
        ),
        TdfField::int(tdf_tag(b"RETY"), rec.rec_type.as_i64()),
        map_float_field(*b"STAF", &rec.row.floats),
        map_int_field(*b"STAI", &rec.row.ints),
        map_str_field(*b"STAS", &rec.row.strings),
        TdfField::string(tdf_tag(b"STOB"), bottom),
        TdfField::string(tdf_tag(b"STOT"), top),
        TdfField::int(tdf_tag(b"SWID"), rec.swid),
        TdfField::int(tdf_tag(b"TABL"), rec.target_uid),
        TdfField::string(tdf_tag(b"TANA"), &rec.target_persona),
        TdfField::string(tdf_tag(b"TITL"), title),
    ]
}

fn rili_field(rivals: &[AutologRival], rival_relation: UserRelationType) -> TdfField {
    let rows = rivals
        .iter()
        .map(|rival| {
            let recs = rival
                .recommendations
                .iter()
                .map(|rec| recommendation_fields(rec, rival_relation))
                .collect();
            vec![
                blaze_user_field(*b"BLUS", rival.blaze_id, &rival.persona, rival_relation),
                TdfField::string(tdf_tag(b"PENA"), &rival.persona),
                TdfField::int(tdf_tag(b"PLSC"), rival.player_score),
                TdfField::list_struct(tdf_tag(b"RECM"), recs),
                TdfField::int(tdf_tag(b"RIBL"), rival.blaze_id),
                TdfField::int(tdf_tag(b"RISC"), rival.rival_score),
            ]
        })
        .collect();
    TdfField::list_struct(tdf_tag(b"RILI"), rows)
}

fn spwa_map_field(chosen: &BTreeMap<i64, Vec<TdfField>>) -> TdfField {
    let entries = chosen
        .iter()
        .map(|(&swid, fields)| (TdfValue::Int(swid), TdfValue::Struct(fields.clone())))
        .collect();
    TdfField::new(
        tdf_tag(b"SPWA"),
        TdfValue::Map {
            key_type: TdfWireType::Int,
            val_type: TdfWireType::Struct,
            entries,
        },
    )
}

fn encode_recs_payload(
    rivals: &[AutologRival],
    chosen: &BTreeMap<i64, Vec<TdfField>>,
    rival_relation: UserRelationType,
) -> Result<Vec<u8>, ProtocolError> {
    encode_tdf(&[rili_field(rivals, rival_relation), spwa_map_field(chosen)])
}

fn pack_matching_walls(
    ordered_walls: &[&(i64, Vec<SpeedWallRow>)],
    working_rivals: &[AutologRival],
    local_id: i64,
    rival_relation: UserRelationType,
    max_payload: usize,
) -> Result<BTreeMap<i64, Vec<TdfField>>, ProtocolError> {
    let active_rec_walls: BTreeSet<i64> = working_rivals
        .iter()
        .flat_map(|r| r.recommendations.iter().map(|rec| rec.swid))
        .collect();
    let mut chosen = BTreeMap::new();
    for (swid, rows) in ordered_walls {
        if !active_rec_walls.contains(swid) {
            continue;
        }
        let candidate_fields = speed_wall_fields(*swid, rows, local_id, rival_relation);
        chosen.insert(*swid, candidate_fields);
        let encoded = encode_recs_payload(working_rivals, &chosen, rival_relation)?;
        if encoded.len() > max_payload {
            chosen.remove(swid);
        }
    }
    Ok(chosen)
}

fn fill_extra_walls(
    ordered_walls: &[&(i64, Vec<SpeedWallRow>)],
    chosen: &mut BTreeMap<i64, Vec<TdfField>>,
    working_rivals: &[AutologRival],
    local_id: i64,
    rival_relation: UserRelationType,
    max_payload: usize,
) -> Result<(), ProtocolError> {
    for (swid, rows) in ordered_walls {
        if chosen.contains_key(swid) {
            continue;
        }
        chosen.insert(
            *swid,
            speed_wall_fields(*swid, rows, local_id, rival_relation),
        );
        let encoded = encode_recs_payload(working_rivals, chosen, rival_relation)?;
        if encoded.len() > max_payload {
            chosen.remove(swid);
        }
    }
    Ok(())
}

/// Encodes `NFS.getInGameRecommendations` (`2050/21`) enforcing all anti-crash invariants:
/// 1. Encoded payload is strictly `<= max_payload` bytes (measuring real `TDF` encoding).
/// 2. Walls referenced by `RILI[*].RECM` are packed first; any `RECM` whose wall does not
///    fit is dropped (`RECM ⊆ SPWA`).
/// 3. Any rival left with zero `RECM` entries is dropped (empty `RECM` crashes `NFS14.exe`).
/// 4. If no rival survives, returns an empty `2050/21` reply.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
#[allow(clippy::too_many_lines)]
pub fn build_in_game_recommendations_reply(
    seq: u16,
    rivals: &[AutologRival],
    walls: &[(i64, Vec<SpeedWallRow>)],
    local_id: i64,
    rival_relation: UserRelationType,
    max_payload: usize,
) -> Result<(Fire2Frame, RecommendationsBuildReport), ProtocolError> {
    let mut working_rivals: Vec<AutologRival> = rivals
        .iter()
        .filter(|r| !r.recommendations.is_empty())
        .cloned()
        .collect();
    if working_rivals.is_empty() {
        return Ok((
            Fire2Frame::reply(
                COMP_NFS,
                CMD_NFS_GET_IN_GAME_RECOMMENDATIONS,
                seq,
                Vec::new(),
            ),
            RecommendationsBuildReport::default(),
        ));
    }

    let rec_wall_ids: BTreeSet<i64> = working_rivals
        .iter()
        .flat_map(|r| r.recommendations.iter().map(|rec| rec.swid))
        .collect();
    let mut ordered_walls: Vec<&(i64, Vec<SpeedWallRow>)> = walls
        .iter()
        .filter(|(swid, _)| rec_wall_ids.contains(swid))
        .collect();
    ordered_walls.extend(
        walls
            .iter()
            .filter(|(swid, _)| !rec_wall_ids.contains(swid)),
    );

    let mut chosen = BTreeMap::new();
    let mut recommendations_dropped = 0usize;
    let mut rivals_dropped = Vec::new();
    while !working_rivals.is_empty() {
        chosen = pack_matching_walls(
            &ordered_walls,
            &working_rivals,
            local_id,
            rival_relation,
            max_payload,
        )?;
        let mut next_rivals = Vec::new();
        let mut dropped_this_round = 0usize;
        for mut rival in working_rivals {
            let before = rival.recommendations.len();
            rival
                .recommendations
                .retain(|rec| chosen.contains_key(&rec.swid));
            dropped_this_round += before - rival.recommendations.len();
            if rival.recommendations.is_empty() {
                rivals_dropped.push(rival.persona);
            } else {
                next_rivals.push(rival);
            }
        }
        recommendations_dropped += dropped_this_round;
        working_rivals = next_rivals;
        if working_rivals.is_empty() {
            break;
        }
        let encoded_len = encode_recs_payload(&working_rivals, &chosen, rival_relation)?.len();
        if encoded_len <= max_payload && dropped_this_round == 0 {
            break;
        }
        if dropped_this_round == 0
            && let Some(last_rival) = working_rivals.last_mut()
        {
            let _ = last_rival.recommendations.pop();
            recommendations_dropped += 1;
            if last_rival.recommendations.is_empty()
                && let Some(gone) = working_rivals.pop()
            {
                rivals_dropped.push(gone.persona);
            }
        }
    }

    if working_rivals.is_empty() {
        return Ok((
            Fire2Frame::reply(
                COMP_NFS,
                CMD_NFS_GET_IN_GAME_RECOMMENDATIONS,
                seq,
                Vec::new(),
            ),
            RecommendationsBuildReport {
                walls_sent: 0,
                recommendations_dropped,
                rivals_dropped,
            },
        ));
    }

    fill_extra_walls(
        &ordered_walls,
        &mut chosen,
        &working_rivals,
        local_id,
        rival_relation,
        max_payload,
    )?;
    let payload = encode_recs_payload(&working_rivals, &chosen, rival_relation)?;
    Ok((
        Fire2Frame::reply(COMP_NFS, CMD_NFS_GET_IN_GAME_RECOMMENDATIONS, seq, payload),
        RecommendationsBuildReport {
            walls_sent: chosen.len(),
            recommendations_dropped,
            rivals_dropped,
        },
    ))
}

/// Computes `Autolog` rivals and `"beat you"` recommendations straight from
/// [`PlayerStatsStore`] while enforcing all `NFS14.exe` anti-crash rules.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
#[allow(clippy::too_many_lines)]
pub fn build_recommendations_for_player<F>(
    seq: u16,
    store: &PlayerStatsStore,
    ctx: &AutologContext,
    persona_of: F,
) -> Result<(Fire2Frame, RecommendationsBuildReport), ProtocolError>
where
    F: Fn(i64) -> String,
{
    let me = ctx.requester_uid;
    if me == 0 {
        return Ok((
            Fire2Frame::reply(
                COMP_NFS,
                CMD_NFS_GET_IN_GAME_RECOMMENDATIONS,
                seq,
                Vec::new(),
            ),
            RecommendationsBuildReport::default(),
        ));
    }

    let ranked = eligible_players(ctx);
    let mine = store.speedwall_ids(me, SPEEDWALL_CATEGORIES);
    let world_ids = store.speedwall_ids(me, WORLD_SPEEDWALL_CATEGORIES);
    let speedlist_ids = store.speedwall_ids(me, UNNAMED_SPEEDWALL_CATEGORIES);
    let recommendable: BTreeSet<i64> = mine.difference(&speedlist_ids).copied().collect();

    let mut rivals = Vec::new();
    let mut all_rival_walls = BTreeSet::new();

    for &pid in &ranked {
        if pid == me {
            continue;
        }
        let theirs = store.speedwall_ids(pid, SPEEDWALL_CATEGORIES);
        if theirs.is_empty() {
            continue;
        }
        all_rival_walls.extend(theirs.iter().copied());
        let persona = persona_of(pid);
        let mut lead = 0i64;
        let mut trail = 0i64;
        let mut beaten = Vec::new();

        for &swid in mine.intersection(&theirs) {
            let rows = store.rows_for_entity(swid, &ranked, &persona_of);
            let my_row = rows.iter().find(|r| r.blaze_id == me);
            let rival_row = rows.iter().find(|r| r.blaze_id == pid);
            let (Some(a_row), Some(b_row)) = (my_row, rival_row) else {
                continue;
            };
            let (Some(a), Some(b)) = (
                primary_stat(&a_row.ints, &a_row.floats),
                primary_stat(&b_row.ints, &b_row.floats),
            ) else {
                continue;
            };
            if a.name != b.name || (a.value - b.value).abs() <= f64::EPSILON {
                continue;
            }
            let me_ahead = if a.lower_is_better {
                a.value < b.value
            } else {
                a.value > b.value
            };
            if me_ahead {
                lead += 1;
                continue;
            }
            trail += 1;
            if recommendable.contains(&swid) {
                beaten.push(AutologRecommendation {
                    swid,
                    target_uid: pid,
                    target_persona: persona.clone(),
                    rec_type: RecommendationType::BeatYou,
                    row: b_row.clone(),
                });
            }
        }

        if beaten.is_empty() {
            continue;
        }
        beaten.sort_by_key(|rec| std::cmp::Reverse(rec.row.updated_at));
        let mut events: Vec<AutologRecommendation> = beaten
            .iter()
            .filter(|rec| !world_ids.contains(&rec.swid))
            .take(EVENT_RECOMMENDATIONS_PER_RIVAL)
            .cloned()
            .collect();
        let remaining = RECOMMENDATIONS_PER_RIVAL.saturating_sub(events.len());
        events.extend(
            beaten
                .into_iter()
                .filter(|rec| world_ids.contains(&rec.swid))
                .take(remaining),
        );

        rivals.push(AutologRival {
            blaze_id: pid,
            persona,
            player_score: lead,
            rival_score: trail,
            recommendations: events,
        });
    }

    let mut ordered_wall_ids: Vec<i64> = all_rival_walls.intersection(&mine).copied().collect();
    ordered_wall_ids.extend(all_rival_walls.difference(&mine).copied());
    let walls: Vec<(i64, Vec<SpeedWallRow>)> = ordered_wall_ids
        .into_iter()
        .map(|swid| (swid, store.rows_for_entity(swid, &ranked, &persona_of)))
        .collect();

    build_in_game_recommendations_reply(
        seq,
        &rivals,
        &walls,
        me,
        ctx.rival_relation,
        ctx.max_payload,
    )
}
