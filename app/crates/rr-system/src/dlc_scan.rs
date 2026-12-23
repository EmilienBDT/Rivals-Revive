//! Official *Need for Speed Rivals* PC DLC scanner inspecting
//! `__Installer/installerdata.xml`, `__Installer/dlc`, and Steam appmanifests.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rr_protocol::dlc::{
    COMPLETE_EDITION_DLCS, DlcId, DlcInventory, OFFICIAL_DLC_CATALOG, descriptor,
};

use crate::discovery::{STEAM_APP_ID, parse_vdf_kv};

/// Summary of official DLC entitlements discovered inside a game installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlcScanReport {
    /// Scanned game root directory.
    pub game_dir: PathBuf,
    /// Unique `<contentID>` tokens extracted from installer manifests.
    pub content_ids: Vec<String>,
    /// Unique `Origin.OFR.*` offer IDs extracted from installer/DLC manifests.
    pub offer_ids: Vec<String>,
    /// Unique numeric Steam depot IDs extracted from `appmanifest_1262600.acf`.
    pub steam_depot_ids: Vec<String>,
    /// Mapped official entitlement inventory reusable by `rr-protocol` / `rr-server`.
    pub inventory: DlcInventory,
    /// Canonical `Blaze` entitlement tags transmitted in the `iroh` client handshake.
    pub handshake_dlc_tags: Vec<String>,
    /// `true` when every pack in [`COMPLETE_EDITION_DLCS`] is present.
    pub complete_edition_detected: bool,
}

/// Scans `game_dir` and any provided Steam library roots for official EA DLC packs.
#[must_use]
pub fn scan_installed_dlcs(game_dir: &Path, steam_library_dirs: &[PathBuf]) -> DlcScanReport {
    let mut content_ids = BTreeSet::new();
    let mut offer_ids = BTreeSet::new();
    let mut steam_depot_ids = BTreeSet::new();
    let mut folder_tags = BTreeSet::new();

    let installer_xml = game_dir.join("__Installer").join("installerdata.xml");
    if let Ok(text) = fs::read_to_string(&installer_xml) {
        content_ids.extend(parse_installerdata_content_ids(&text));
        offer_ids.extend(extract_origin_offer_ids(&text));
    }

    let dlc_dir = game_dir.join("__Installer").join("dlc");
    if dlc_dir.is_dir() {
        scan_dlc_dir_recursive(
            &dlc_dir,
            3,
            &mut content_ids,
            &mut offer_ids,
            &mut folder_tags,
        );
    }

    for lib in steam_library_dirs {
        let manifest = lib
            .join("steamapps")
            .join(format!("appmanifest_{STEAM_APP_ID}.acf"));
        if let Ok(text) = fs::read_to_string(&manifest) {
            steam_depot_ids.extend(parse_steam_appmanifest_depots(&text));
        }
    }

    let mut token_strings: Vec<String> = Vec::new();
    token_strings.extend(content_ids.iter().cloned());
    token_strings.extend(offer_ids.iter().cloned());
    token_strings.extend(folder_tags.iter().cloned());
    let token_refs: Vec<&str> = token_strings.iter().map(String::as_str).collect();

    let mut inventory = DlcInventory::from_detected_tokens(&token_refs);
    if !inventory.contains(DlcId::OnlineAccess)
        && (installer_xml.is_file() || game_dir.join("NFS14.exe").is_file())
    {
        inventory = DlcInventory::base_game();
    }

    let complete_edition_detected = COMPLETE_EDITION_DLCS
        .iter()
        .all(|&id| inventory.contains(id));

    let handshake_dlc_tags: Vec<String> = OFFICIAL_DLC_CATALOG
        .iter()
        .filter(|desc| inventory.contains(desc.id))
        .map(|desc| desc.tag.to_owned())
        .collect();

    DlcScanReport {
        game_dir: game_dir.to_path_buf(),
        content_ids: content_ids.into_iter().collect(),
        offer_ids: offer_ids.into_iter().collect(),
        steam_depot_ids: steam_depot_ids.into_iter().collect(),
        inventory,
        handshake_dlc_tags,
        complete_edition_detected,
    }
}

/// Extracts unique `<contentID>...</contentID>` values from `installerdata.xml` text.
#[must_use]
pub fn parse_installerdata_content_ids(xml: &str) -> Vec<String> {
    let lower = xml.to_ascii_lowercase();
    let open = "<contentid>";
    let close = "</contentid>";
    let mut found = BTreeSet::new();
    let mut cursor = 0usize;

    while let Some(rel_start) = lower[cursor..].find(open) {
        let val_start = cursor + rel_start + open.len();
        let Some(rel_end) = lower[val_start..].find(close) else {
            break;
        };
        let val_end = val_start + rel_end;
        let value = xml[val_start..val_end].trim();
        if !value.is_empty() && value.len() <= 64 {
            found.insert(value.to_owned());
        }
        cursor = val_end + close.len();
    }

    found.into_iter().collect()
}

/// Extracts unique `Origin.OFR.<...>` offer ID tokens from arbitrary manifest text.
#[must_use]
pub fn extract_origin_offer_ids(text: &str) -> Vec<String> {
    const PREFIX: &str = "Origin.OFR.";
    let mut found = BTreeSet::new();
    let mut cursor = 0usize;

    while let Some(rel) = text[cursor..].find(PREFIX) {
        let start = cursor + rel;
        let rest = &text[start..];
        let len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
            .count();
        if len > PREFIX.len() {
            let token = &rest[..len];
            found.insert(token.to_owned());
        }
        cursor = start + len.max(PREFIX.len());
    }

    found.into_iter().collect()
}

/// Extracts numeric depot keys listed inside `"InstalledDepots" { ... }` of a Steam `.acf` file.
#[must_use]
pub fn parse_steam_appmanifest_depots(acf: &str) -> Vec<String> {
    let mut depots = BTreeSet::new();
    let mut in_depots = false;
    let mut depth = 0i32;

    for raw_line in acf.lines() {
        let line = raw_line.trim();
        if !in_depots {
            if line.eq_ignore_ascii_case("\"InstalledDepots\"") {
                in_depots = true;
                depth = 0;
            }
            continue;
        }
        if line == "{" {
            depth += 1;
            continue;
        }
        if line == "}" {
            depth -= 1;
            if depth <= 0 {
                break;
            }
            continue;
        }
        if depth == 1
            && let Some(rest) = line.strip_prefix('"')
            && let Some(end) = rest.find('"')
        {
            let candidate = &rest[..end];
            if !candidate.is_empty() && candidate.bytes().all(|b| b.is_ascii_digit()) {
                depots.insert(candidate.to_owned());
            }
        } else if depth == 1
            && let Some((k, _)) = parse_vdf_kv(line)
            && !k.is_empty()
            && k.bytes().all(|b| b.is_ascii_digit())
        {
            depots.insert(k);
        }
    }

    depots.into_iter().collect()
}

fn scan_dlc_dir_recursive(
    dir: &Path,
    depth_remaining: usize,
    content_ids: &mut BTreeSet<String>,
    offer_ids: &mut BTreeSet<String>,
    folder_tags: &mut BTreeSet<String>,
) {
    if depth_remaining == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                match_dlc_folder_name(name, folder_tags);
            }
            scan_dlc_dir_recursive(
                &path,
                depth_remaining - 1,
                content_ids,
                offer_ids,
                folder_tags,
            );
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        if matches!(ext.as_deref(), Some("xml" | "mfst" | "txt"))
            && let Ok(text) = fs::read_to_string(&path)
        {
            content_ids.extend(parse_installerdata_content_ids(&text));
            offer_ids.extend(extract_origin_offer_ids(&text));
        }
    }
}

fn match_dlc_folder_name(name: &str, out: &mut BTreeSet<String>) {
    let lower = name.to_ascii_lowercase();
    let matches: &[(DlcId, &str)] = &[
        (DlcId::FerrariEdizioniSpeciali, "ferrari"),
        (DlcId::SimplyJaguar, "jaguar"),
        (DlcId::ConceptLamborghini, "lamborghini"),
        (DlcId::CompleteMoviePack, "movie"),
        (DlcId::KoenigseggOne1, "koenigsegg"),
        (DlcId::LoadedGarage, "loaded"),
        (DlcId::Timesavers, "timesaver"),
        (DlcId::Overwatch, "overwatch"),
    ];
    for &(dlc_id, keyword) in matches {
        if lower.contains(keyword) {
            out.insert(descriptor(dlc_id).tag.to_owned());
        }
    }
}
