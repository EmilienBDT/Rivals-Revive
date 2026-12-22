//! `GameReporting` (component `28`) parser and persistent player stats store
//! with atomic `JSON` snapshots and `JSONL` journal recovery.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::ProtocolError;
use crate::tdf::{TdfField, TdfValue, decode_tdf, find_field, tdf_tag};

/// Priority order of primary `SpeedWalls` metrics: `(stat_name, lower_is_better)`.
const PRIMARY_STATS: &[(&str, bool)] = &[
    ("eventTime", true),
    ("speed", false),
    ("AverageSpeed", false),
    ("distance", false),
];

/// Single player's stat maps decoded from a `GameReporting` payload.
#[derive(Debug, Clone, PartialEq)]
pub struct PlayerReportEntry {
    /// Target object identifier (`ENTI`) within the report category.
    pub entity_id: i64,
    /// Integer statistics (`STAI`).
    pub ints: BTreeMap<String, i64>,
    /// Floating-point statistics (`STAF`).
    pub floats: BTreeMap<String, f32>,
    /// String statistics (`STAS`).
    pub strings: BTreeMap<String, String>,
}

/// Parsed `GameReporting.submitGameReport` (`28/2`) payload.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedGameReport {
    /// Report category name (`GTYP`), e.g. `"SpeedCameras00596c35"`.
    pub category: String,
    /// Completion flag (`FNSH`).
    pub finished: i64,
    /// Game reporting ID (`GRID`).
    pub grid: i64,
    /// `TDF` class identifier of `RPRT.GAME` (typically `0xF3E3_0E29`).
    pub tdf_id: i64,
    /// Per-player report entries keyed by `Blaze` UID.
    pub players: BTreeMap<i64, PlayerReportEntry>,
}

/// Main comparable result extracted from a `SpeedWalls` row.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PrimaryStat {
    /// Stat key name (`"eventTime"`, `"speed"`, `"AverageSpeed"`, or `"distance"`).
    pub name: &'static str,
    /// Numeric value converted to `f64` for comparison.
    pub value: f64,
    /// `true` when smaller values are better (`"eventTime"`).
    pub lower_is_better: bool,
}

/// Persisted state for one `(player, category, entity_id)` slot.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StoredEntityStats {
    /// Integer statistics.
    pub ints: BTreeMap<String, i64>,
    /// Floating-point statistics.
    pub floats: BTreeMap<String, f32>,
    /// String statistics.
    pub strings: BTreeMap<String, String>,
    /// Last update Unix timestamp (seconds).
    pub updated_at: i64,
    /// Number of merged reports contributing to this slot.
    pub reports_count: u64,
}

/// One player's row returned for a `SpeedWalls` entity.
#[derive(Debug, Clone, PartialEq)]
pub struct SpeedWallRow {
    /// Player `Blaze` UID.
    pub blaze_id: i64,
    /// Display persona for `BLUS.PENA`.
    pub persona: String,
    /// Integer statistics (`STAI`).
    pub ints: BTreeMap<String, i64>,
    /// Floating-point statistics (`STAF`).
    pub floats: BTreeMap<String, f32>,
    /// String statistics (`STAS`).
    pub strings: BTreeMap<String, String>,
    /// Last update Unix timestamp (seconds).
    pub updated_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct JournalEntry {
    t: i64,
    category: String,
    entity_id: i64,
    ints: BTreeMap<String, i64>,
    floats: BTreeMap<String, f32>,
    strings: BTreeMap<String, String>,
}

type CategoryMap = BTreeMap<String, BTreeMap<i64, StoredEntityStats>>;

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

fn get_map_int(fields: &[TdfField], tag: [u8; 4]) -> BTreeMap<String, i64> {
    let Some(TdfValue::Map { entries, .. }) = find_field(fields, tdf_tag(&tag)) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        if let (TdfValue::String(key), TdfValue::Int(val)) = (k, v) {
            out.insert(key.clone(), *val);
        }
    }
    out
}

fn get_map_float(fields: &[TdfField], tag: [u8; 4]) -> BTreeMap<String, f32> {
    let Some(TdfValue::Map { entries, .. }) = find_field(fields, tdf_tag(&tag)) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        if let (TdfValue::String(key), TdfValue::Float(val)) = (k, v) {
            out.insert(key.clone(), *val);
        }
    }
    out
}

fn get_map_str(fields: &[TdfField], tag: [u8; 4]) -> BTreeMap<String, String> {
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

/// Decodes a `GameReporting.submitGameReport` (`28/2`) `TDF` payload.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if the payload lacks `RPRT.GAME.GAME.PLYR`.
pub fn parse_game_report(payload: &[u8]) -> Result<ParsedGameReport, ProtocolError> {
    let top = decode_tdf(payload)?;
    let finished = get_int(&top, *b"FNSH").unwrap_or(0);
    let Some(TdfValue::Struct(rprt)) = find_field(&top, tdf_tag(b"RPRT")) else {
        return Err(ProtocolError::TdfDecode(
            "GameReporting payload missing RPRT struct".to_owned(),
        ));
    };
    let category = get_str(rprt, *b"GTYP").unwrap_or_default().to_owned();
    let grid = get_int(rprt, *b"GRID").unwrap_or(0);

    let Some(TdfValue::Variable(Some(var_game))) = find_field(rprt, tdf_tag(b"GAME")) else {
        return Err(ProtocolError::TdfDecode(
            "GameReporting RPRT missing variable GAME".to_owned(),
        ));
    };
    let Some(TdfValue::Struct(inner_game)) = find_field(&var_game.fields, tdf_tag(b"GAME")) else {
        return Err(ProtocolError::TdfDecode(
            "GameReporting variable GAME missing inner GAME struct".to_owned(),
        ));
    };
    let mut players = BTreeMap::new();
    if let Some(TdfValue::Map { entries, .. }) = find_field(inner_game, tdf_tag(b"PLYR")) {
        for (k, v) in entries {
            if let (TdfValue::Int(uid), TdfValue::Struct(pfields)) = (k, v) {
                players.insert(
                    *uid,
                    PlayerReportEntry {
                        entity_id: get_int(pfields, *b"ENTI").unwrap_or(0),
                        ints: get_map_int(pfields, *b"STAI"),
                        floats: get_map_float(pfields, *b"STAF"),
                        strings: get_map_str(pfields, *b"STAS"),
                    },
                );
            }
        }
    }

    Ok(ParsedGameReport {
        category,
        finished,
        grid,
        tdf_id: var_game.tdf_id,
        players,
    })
}

/// Extracts the primary comparable statistic from a player's stat maps.
#[must_use]
pub fn primary_stat(
    ints: &BTreeMap<String, i64>,
    floats: &BTreeMap<String, f32>,
) -> Option<PrimaryStat> {
    for &(name, lower_is_better) in PRIMARY_STATS {
        if let Some(&v) = floats.get(name) {
            let value = f64::from(v);
            if value.is_finite() {
                return Some(PrimaryStat {
                    name,
                    value,
                    lower_is_better,
                });
            }
        }
        if let Some(&v) = ints.get(name) {
            #[allow(clippy::cast_precision_loss)]
            let value = v as f64;
            return Some(PrimaryStat {
                name,
                value,
                lower_is_better,
            });
        }
    }
    None
}

fn slot_rank(slot: &StoredEntityStats) -> (u8, f64, i64) {
    primary_stat(&slot.ints, &slot.floats).map_or((0, 0.0, slot.updated_at), |stat| {
        let score = if stat.lower_is_better {
            -stat.value
        } else {
            stat.value
        };
        (1, score, slot.updated_at)
    })
}

fn cmp_slot_rank(a: &StoredEntityStats, b: &StoredEntityStats) -> Ordering {
    let ra = slot_rank(a);
    let rb = slot_rank(b);
    ra.0.cmp(&rb.0)
        .then_with(|| ra.1.total_cmp(&rb.1))
        .then_with(|| ra.2.cmp(&rb.2))
}

/// In-memory and optionally disk-backed player stats store populated by `GameReporting`.
#[derive(Debug, Clone, Default)]
pub struct PlayerStatsStore {
    root: Option<PathBuf>,
    players: BTreeMap<i64, CategoryMap>,
}

impl PlayerStatsStore {
    /// Creates an in-memory stats store with no disk persistence.
    #[must_use]
    pub const fn new_in_memory() -> Self {
        Self {
            root: None,
            players: BTreeMap::new(),
        }
    }

    /// Opens a disk-backed stats store at `root`, loading existing `stats/<pid>.json`
    /// snapshots and automatically rebuilding corrupt snapshots from `reports/<pid>.jsonl`.
    #[must_use]
    pub fn open(root: impl Into<PathBuf>) -> Self {
        let root_path = root.into();
        let mut store = Self {
            root: Some(root_path.clone()),
            players: BTreeMap::new(),
        };
        let stats_dir = root_path.join("stats");
        let Ok(entries) = fs::read_dir(&stats_dir) else {
            return store;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(uid) = stem.parse::<i64>() else {
                continue;
            };
            if let Some(state) = store.load_or_recover_player(uid) {
                store.players.insert(uid, state);
            }
        }
        store
    }

    /// Merges a parsed [`ParsedGameReport`] into the store and persists snapshots if backed
    /// by a directory. Returns the list of updated player UIDs.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Io`] if writing the journal or atomic snapshot fails.
    pub fn record_report(
        &mut self,
        report: &ParsedGameReport,
        now_secs: i64,
    ) -> Result<Vec<i64>, ProtocolError> {
        let mut updated = Vec::with_capacity(report.players.len());
        for (&uid, entry) in &report.players {
            let state = self.players.entry(uid).or_default();
            let slot = state
                .entry(report.category.clone())
                .or_default()
                .entry(entry.entity_id)
                .or_default();
            for (k, v) in &entry.ints {
                slot.ints.insert(k.clone(), *v);
            }
            for (k, v) in &entry.floats {
                slot.floats.insert(k.clone(), *v);
            }
            for (k, v) in &entry.strings {
                slot.strings.insert(k.clone(), v.clone());
            }
            slot.updated_at = now_secs;
            slot.reports_count = slot.reports_count.saturating_add(1);

            if self.root.is_some() {
                self.append_journal(uid, &report.category, entry, now_secs)?;
                self.save_snapshot(uid)?;
            }
            updated.push(uid);
        }
        Ok(updated)
    }

    /// Returns all non-zero entity IDs recorded by `uid` under categories starting with
    /// any prefix in `prefixes`.
    #[must_use]
    pub fn speedwall_ids(&self, uid: i64, prefixes: &[&str]) -> BTreeSet<i64> {
        let Some(cats) = self.players.get(&uid) else {
            return BTreeSet::new();
        };
        let mut ids = BTreeSet::new();
        for (cat, entities) in cats {
            if prefixes.iter().any(|prefix| cat.starts_with(prefix)) {
                for &entity_id in entities.keys() {
                    if entity_id != 0 {
                        ids.insert(entity_id);
                    }
                }
            }
        }
        ids
    }

    /// Returns the best `SpeedWalls` row per allowed player for `entity_id`.
    /// Never mixes statistics from separate attempts/categories.
    #[must_use]
    pub fn rows_for_entity<F>(
        &self,
        entity_id: i64,
        allowed_uids: &BTreeSet<i64>,
        persona_of: F,
    ) -> Vec<SpeedWallRow>
    where
        F: Fn(i64) -> String,
    {
        let mut rows = Vec::new();
        for (&uid, cats) in &self.players {
            if !allowed_uids.contains(&uid) {
                continue;
            }
            let best = cats
                .values()
                .filter_map(|entities| entities.get(&entity_id))
                .max_by(|a, b| cmp_slot_rank(a, b));
            if let Some(slot) = best {
                rows.push(SpeedWallRow {
                    blaze_id: uid,
                    persona: persona_of(uid),
                    ints: slot.ints.clone(),
                    floats: slot.floats.clone(),
                    strings: slot.strings.clone(),
                    updated_at: slot.updated_at,
                });
            }
        }
        rows
    }

    /// Returns the stored category map for `uid`, if present.
    #[must_use]
    pub fn player_state(&self, uid: i64) -> Option<&CategoryMap> {
        self.players.get(&uid)
    }

    fn load_or_recover_player(&self, uid: i64) -> Option<CategoryMap> {
        let root = self.root.as_ref()?;
        let stats_path = root.join("stats").join(format!("{uid}.json"));
        if let Ok(raw) = fs::read_to_string(&stats_path)
            && let Ok(parsed) = serde_json::from_str::<CategoryMap>(&raw)
        {
            return Some(parsed);
        }
        let replayed = self.replay_journal(uid);
        if !replayed.is_empty() {
            let _ = self.write_snapshot_map(uid, &replayed);
        }
        Some(replayed)
    }

    fn replay_journal(&self, uid: i64) -> CategoryMap {
        let mut state = CategoryMap::new();
        let Some(root) = self.root.as_ref() else {
            return state;
        };
        let journal_path = root.join("reports").join(format!("{uid}.jsonl"));
        let Ok(content) = fs::read_to_string(journal_path) else {
            return state;
        };
        for line in content.lines() {
            let Ok(entry) = serde_json::from_str::<JournalEntry>(line) else {
                continue;
            };
            let slot = state
                .entry(entry.category)
                .or_default()
                .entry(entry.entity_id)
                .or_default();
            for (k, v) in entry.ints {
                slot.ints.insert(k, v);
            }
            for (k, v) in entry.floats {
                slot.floats.insert(k, v);
            }
            for (k, v) in entry.strings {
                slot.strings.insert(k, v);
            }
            slot.updated_at = entry.t;
            slot.reports_count = slot.reports_count.saturating_add(1);
        }
        state
    }

    fn append_journal(
        &self,
        uid: i64,
        category: &str,
        entry: &PlayerReportEntry,
        now_secs: i64,
    ) -> Result<(), ProtocolError> {
        let Some(root) = self.root.as_ref() else {
            return Ok(());
        };
        let dir = root.join("reports");
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{uid}.jsonl"));
        let rec = JournalEntry {
            t: now_secs,
            category: category.to_owned(),
            entity_id: entry.entity_id,
            ints: entry.ints.clone(),
            floats: entry.floats.clone(),
            strings: entry.strings.clone(),
        };
        let mut line = serde_json::to_vec(&rec)
            .map_err(|err| ProtocolError::TdfEncode(format!("journal json encode: {err}")))?;
        line.push(b'\n');
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(&line)?;
        Ok(())
    }

    fn save_snapshot(&self, uid: i64) -> Result<(), ProtocolError> {
        let Some(state) = self.players.get(&uid) else {
            return Ok(());
        };
        self.write_snapshot_map(uid, state)
    }

    fn write_snapshot_map(&self, uid: i64, state: &CategoryMap) -> Result<(), ProtocolError> {
        let Some(root) = self.root.as_ref() else {
            return Ok(());
        };
        let dir = root.join("stats");
        fs::create_dir_all(&dir)?;
        let target = dir.join(format!("{uid}.json"));
        let tmp = dir.join(format!("{uid}.json.tmp"));
        let encoded = serde_json::to_vec_pretty(state)
            .map_err(|err| ProtocolError::TdfEncode(format!("stats json encode: {err}")))?;
        fs::write(&tmp, encoded)?;
        fs::rename(&tmp, &target)?;
        Ok(())
    }
}
