//! Unified dispatcher for `Stats` (`7`), `AssociationLists` (`25`),
//! `GameReporting` (`28`), and `NFS` (`2050`) RPC frames.

use super::autolog::{
    AutologContext, build_autolog_playlist_reply, build_geolocation_info_reply,
    build_get_lists_reply, build_in_game_speed_walls_reply, build_key_scopes_reply,
    build_recommendations_for_player, build_special_guest_info_reply, build_stat_group_reply,
    build_stats_async_notification, eligible_players, parse_blid_request,
    parse_speed_walls_request, parse_stat_group_name, parse_stats_async_request,
};
use super::constants::{
    CMD_ASSOC_GET_LISTS, CMD_NFS_GET_AUTOLOG_PLAYLIST, CMD_NFS_GET_GEOLOCATION_INFO,
    CMD_NFS_GET_IN_GAME_RECOMMENDATIONS, CMD_NFS_GET_IN_GAME_SPEED_WALLS,
    CMD_NFS_GET_SPECIAL_GUEST_INFO, CMD_NFS_GET_SPECIAL_GUEST_SPEED_WALL,
    CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE, CMD_STATS_GET_KEY_SCOPES_MAP, CMD_STATS_GET_STAT_GROUP,
    CMD_STATS_GET_STATS_BY_GROUP_ASYNC, COMP_ASSOCIATION_LISTS, COMP_GAME_REPORTING, COMP_NFS,
    COMP_STATS, SPEEDWALL_CATEGORIES,
};
use super::reporting::{PlayerStatsStore, parse_game_report};
use crate::ProtocolError;
use crate::fire2::Fire2Frame;

/// Reply plus optional follow-up notifications produced by [`NfsAuxiliaryRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsAuxiliaryOutcome {
    /// Synchronous `Fire2` reply frame.
    pub reply: Fire2Frame,
    /// Asynchronous notifications to emit after `reply` (e.g. `7/0x32`).
    pub notifications: Vec<Fire2Frame>,
}

/// Stateless router handling `Stats`, `AssociationLists`, `GameReporting`, and `NFS`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NfsAuxiliaryRouter;

impl NfsAuxiliaryRouter {
    /// Dispatches one incoming `Fire2` request frame if it targets component `7`, `25`, `28`,
    /// or `2050`. Returns `Ok(None)` for unrelated components or unknown commands.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if decoding a structured request or encoding a reply fails.
    pub fn handle_frame<F>(
        frame: &Fire2Frame,
        store: &mut PlayerStatsStore,
        ctx: &AutologContext,
        now_secs: i64,
        persona_of: F,
    ) -> Result<Option<NfsAuxiliaryOutcome>, ProtocolError>
    where
        F: Fn(i64) -> String,
    {
        let reply_only = |reply| {
            Ok(Some(NfsAuxiliaryOutcome {
                reply,
                notifications: Vec::new(),
            }))
        };
        match (frame.component, frame.command) {
            (COMP_STATS, CMD_STATS_GET_KEY_SCOPES_MAP) => {
                reply_only(build_key_scopes_reply(frame.seq)?)
            }
            (COMP_STATS, CMD_STATS_GET_STAT_GROUP) => {
                let name = parse_stat_group_name(&frame.payload)?;
                reply_only(build_stat_group_reply(frame.seq, &name)?)
            }
            (COMP_STATS, CMD_STATS_GET_STATS_BY_GROUP_ASYNC) => {
                let (view_id, group_name, entity_ids) = parse_stats_async_request(&frame.payload)?;
                Ok(Some(NfsAuxiliaryOutcome {
                    reply: Fire2Frame::reply(COMP_STATS, frame.command, frame.seq, Vec::new()),
                    notifications: vec![build_stats_async_notification(
                        0,
                        view_id,
                        &group_name,
                        &entity_ids,
                    )?],
                }))
            }
            (COMP_ASSOCIATION_LISTS, CMD_ASSOC_GET_LISTS) => {
                reply_only(build_get_lists_reply(frame.seq)?)
            }
            (COMP_GAME_REPORTING, _) => {
                if let Ok(report) = parse_game_report(&frame.payload) {
                    let _ = store.record_report(&report, now_secs);
                }
                reply_only(Fire2Frame::reply(
                    COMP_GAME_REPORTING,
                    frame.command,
                    frame.seq,
                    Vec::new(),
                ))
            }
            (COMP_NFS, CMD_NFS_GET_GEOLOCATION_INFO) => reply_only(build_geolocation_info_reply(
                frame.seq,
                ctx.requester_uid,
                &ctx.country,
            )?),
            (COMP_NFS, CMD_NFS_GET_IN_GAME_SPEED_WALLS) => {
                let (blid, swis) = parse_speed_walls_request(&frame.payload)?;
                let me = if blid != 0 { blid } else { ctx.requester_uid };
                let ranked = eligible_players(ctx);
                let walls: Vec<_> = swis
                    .into_iter()
                    .map(|swid| (swid, store.rows_for_entity(swid, &ranked, &persona_of)))
                    .collect();
                reply_only(build_in_game_speed_walls_reply(
                    frame.seq,
                    CMD_NFS_GET_IN_GAME_SPEED_WALLS,
                    &walls,
                    me,
                    ctx.rival_relation,
                )?)
            }
            (COMP_NFS, CMD_NFS_GET_IN_GAME_RECOMMENDATIONS) => {
                let blid = parse_blid_request(&frame.payload)?;
                let mut effective = ctx.clone();
                if blid != 0 {
                    effective.requester_uid = blid;
                }
                // Touching SPEEDWALL_CATEGORIES keeps reference explicit for diagnostics.
                let _ = SPEEDWALL_CATEGORIES;
                let (reply, _) =
                    build_recommendations_for_player(frame.seq, store, &effective, persona_of)?;
                reply_only(reply)
            }
            (COMP_NFS, CMD_NFS_GET_SPECIAL_GUEST_INFO) => {
                reply_only(build_special_guest_info_reply(frame.seq)?)
            }
            (COMP_NFS, CMD_NFS_GET_SPECIAL_GUEST_SPEED_WALL) => {
                let (_blid, swis) = parse_speed_walls_request(&frame.payload)?;
                let walls: Vec<_> = swis.into_iter().map(|swid| (swid, Vec::new())).collect();
                reply_only(build_in_game_speed_walls_reply(
                    frame.seq,
                    CMD_NFS_GET_SPECIAL_GUEST_SPEED_WALL,
                    &walls,
                    ctx.requester_uid,
                    ctx.rival_relation,
                )?)
            }
            (COMP_NFS, CMD_NFS_GET_AUTOLOG_PLAYLIST) => {
                let blid = parse_blid_request(&frame.payload)?;
                let uid = if blid != 0 { blid } else { ctx.requester_uid };
                reply_only(build_autolog_playlist_reply(frame.seq, uid)?)
            }
            (COMP_NFS, CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE) => reply_only(Fire2Frame::reply(
                COMP_NFS,
                CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE,
                frame.seq,
                Vec::new(),
            )),
            _ => Ok(None),
        }
    }
}
