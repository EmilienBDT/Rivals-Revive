//! Constants and enums for `Blaze` `Stats` (`7`), `AssociationLists` (`25`),
//! `GameReporting` (`28`), and `NFS` (`2050`) components in *Need for Speed Rivals*.

pub use crate::blaze::constants::{
    COMP_ASSOCIATION_LISTS, COMP_GAME_REPORTING, COMP_NFS, COMP_STATS,
};

/// `Stats.getStatGroup` (`7/4`).
pub const CMD_STATS_GET_STAT_GROUP: u16 = 4;
/// `Stats.getKeyScopesMap` (`7/15`).
pub const CMD_STATS_GET_KEY_SCOPES_MAP: u16 = 15;
/// `Stats.getStatsByGroupAsync` (`7/16`).
pub const CMD_STATS_GET_STATS_BY_GROUP_ASYNC: u16 = 16;
/// `Stats` async notification `GetStatsAsyncNotification` (`7/0x32`).
pub const NOTIFY_STATS_GET_STATS_ASYNC: u16 = 0x32;

/// `AssociationLists.getLists` (`25/6`).
pub const CMD_ASSOC_GET_LISTS: u16 = 6;

/// `GameReporting.submitGameReport` (`28/2`).
pub const CMD_GAME_REPORTING_SUBMIT: u16 = 2;

/// `NFS.getInGameSpeedWalls` (`2050/20`).
pub const CMD_NFS_GET_IN_GAME_SPEED_WALLS: u16 = 20;
/// `NFS.getInGameRecommendations` (`2050/21`).
pub const CMD_NFS_GET_IN_GAME_RECOMMENDATIONS: u16 = 21;
/// `NFS.getAutologPlaylist` (`2050/29`).
pub const CMD_NFS_GET_AUTOLOG_PLAYLIST: u16 = 29;
/// `NFS.setRecommendationRivalScore` (`2050/31`).
pub const CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE: u16 = 31;
/// `NFS.getGeolocationInfo` (`2050/38`).
pub const CMD_NFS_GET_GEOLOCATION_INFO: u16 = 38;
/// `NFS.getSpecialGuestInfo` (`2050/39`).
pub const CMD_NFS_GET_SPECIAL_GUEST_INFO: u16 = 39;
/// `NFS.getSpecialGuestSpeedWall` (`2050/41`).
pub const CMD_NFS_GET_SPECIAL_GUEST_SPEED_WALL: u16 = 41;

/// `TDF` class ID of `RPRT.GAME` in `NFS14.exe` `GameReporting` payloads.
pub const REPORT_TDF_ID: i64 = 0xF3E3_0E29;
/// Strict payload budget (bytes) for `NFS.getInGameRecommendations` (`2050/21`).
pub const RECOMMENDATIONS_MAX_PAYLOAD: usize = 60_000;
/// Maximum `"beat you"` recommendation entries emitted per rival.
pub const RECOMMENDATIONS_PER_RIVAL: usize = 20;
/// Maximum event recommendation entries reserved per rival before world walls fill the rest.
pub const EVENT_RECOMMENDATIONS_PER_RIVAL: usize = 10;

/// Report category prefixes representing `SpeedWalls` in `NFS14.exe`.
pub const SPEEDWALL_CATEGORIES: &[&str] = &[
    "SpeedCameras",
    "RacerRoadRule",
    "JumpSpots",
    "Speedlist",
    "Hunted",
    "DirectedRaces",
    "HotPursuit",
    "RapidResponse",
    "TimeAttack",
    "Interceptor",
    "DriftCorners",
];

/// Open-world `SpeedWalls` (cameras, speed zones, jumps).
pub const WORLD_SPEEDWALL_CATEGORIES: &[&str] = &["SpeedCameras", "RacerRoadRule", "JumpSpots"];

/// `SpeedWalls` categories that `Autolog` rival cards cannot label (`Speedlist` type `12`
/// renders as `"INVALID SPEEDWALL: 12"` in `NFS14.exe`).
pub const UNNAMED_SPEEDWALL_CATEGORIES: &[&str] = &["Speedlist"];

/// Exact 11 `Autolog` story template identifiers compiled into `NFS14.exe`.
pub const AUTOLOG_STORY_TEMPLATES: &[&str] = &[
    "ID_HOT_TITLE",
    "ID_HOT_STORY_TOP",
    "ID_HOT_STORY_BOTTOM",
    "ID_POPULAR_TITLE",
    "ID_POPULAR_STORY_TOP",
    "ID_POPULAR_STORY_BOTTOM",
    "ID_BEAT_YOU_TITLE",
    "ID_BEAT_YOU_STORY_ONE_TOP",
    "ID_BEAT_YOU_STORY_ONE_BOTTOM",
    "ID_REC_PE_RECOMMENDATION_BEATEN",
    "ID_REC_PE_RECOMMENDATION_NOT_BEATEN",
];

/// `BlazeUser.URTY` relation enum values assumed by `NFS14.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum UserRelationType {
    /// Unset relation.
    NotSet = 0,
    /// The requesting player itself.
    LocalPlayer = 1,
    /// Friend / rival shown on `SpeedWalls` and `Autolog`.
    Friend = 2,
    /// Recently met player.
    RecentlyPlayed = 3,
}

impl UserRelationType {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }
}

/// `Autolog` recommendation type (`RETY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum RecommendationType {
    /// Rival beat the local player's score.
    BeatYou = 0,
    /// Hot / trending event.
    Hot = 1,
    /// Popular event.
    Popular = 2,
}

impl RecommendationType {
    /// Returns the raw `TDF` integer discriminant.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Returns the official `NFS14.exe` `TITL` template string for this recommendation type.
    #[must_use]
    pub const fn title_template(self) -> &'static str {
        match self {
            Self::BeatYou => "ID_BEAT_YOU_TITLE",
            Self::Hot => "ID_HOT_TITLE",
            Self::Popular => "ID_POPULAR_TITLE",
        }
    }

    /// Returns the official `NFS14.exe` `(STOT, STOB)` story templates for this type.
    #[must_use]
    pub const fn story_templates(self) -> (&'static str, &'static str) {
        match self {
            Self::BeatYou => ("ID_BEAT_YOU_STORY_ONE_TOP", "ID_BEAT_YOU_STORY_ONE_BOTTOM"),
            Self::Hot => ("ID_HOT_STORY_TOP", "ID_HOT_STORY_BOTTOM"),
            Self::Popular => ("ID_POPULAR_STORY_TOP", "ID_POPULAR_STORY_BOTTOM"),
        }
    }
}
