//! `Stats` (`7`), `AssociationLists` (`25`), `GameReporting` (`28`), and `NFS`
//! (`2050`) `SpeedWalls` / anti-crash `Autolog` protocol components.

pub mod autolog;
pub mod constants;
pub mod reporting;
pub mod router;

pub use autolog::{
    AutologContext, AutologRecommendation, AutologRival, RecommendationsBuildReport,
    build_autolog_playlist_reply, build_geolocation_info_reply, build_get_lists_reply,
    build_in_game_recommendations_reply, build_in_game_speed_walls_reply, build_key_scopes_reply,
    build_recommendations_for_player, build_special_guest_info_reply, build_stat_group_reply,
    build_stats_async_notification, eligible_players, parse_blid_request,
    parse_speed_walls_request, parse_stat_group_name, parse_stats_async_request,
};
pub use constants::{
    AUTOLOG_STORY_TEMPLATES, CMD_ASSOC_GET_LISTS, CMD_GAME_REPORTING_SUBMIT,
    CMD_NFS_GET_AUTOLOG_PLAYLIST, CMD_NFS_GET_GEOLOCATION_INFO,
    CMD_NFS_GET_IN_GAME_RECOMMENDATIONS, CMD_NFS_GET_IN_GAME_SPEED_WALLS,
    CMD_NFS_GET_SPECIAL_GUEST_INFO, CMD_NFS_GET_SPECIAL_GUEST_SPEED_WALL,
    CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE, CMD_STATS_GET_KEY_SCOPES_MAP, CMD_STATS_GET_STAT_GROUP,
    CMD_STATS_GET_STATS_BY_GROUP_ASYNC, COMP_ASSOCIATION_LISTS, COMP_GAME_REPORTING, COMP_NFS,
    COMP_STATS, EVENT_RECOMMENDATIONS_PER_RIVAL, NOTIFY_STATS_GET_STATS_ASYNC,
    RECOMMENDATIONS_MAX_PAYLOAD, RECOMMENDATIONS_PER_RIVAL, REPORT_TDF_ID, RecommendationType,
    SPEEDWALL_CATEGORIES, UNNAMED_SPEEDWALL_CATEGORIES, UserRelationType,
    WORLD_SPEEDWALL_CATEGORIES,
};
pub use reporting::{
    ParsedGameReport, PlayerReportEntry, PlayerStatsStore, PrimaryStat, SpeedWallRow,
    StoredEntityStats, parse_game_report, primary_stat,
};
pub use router::{NfsAuxiliaryOutcome, NfsAuxiliaryRouter};
