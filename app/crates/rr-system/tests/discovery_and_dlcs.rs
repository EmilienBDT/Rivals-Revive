//! Tests for process classification, Steam VDF/ACF parsing, official DLC scanning,
//! and read-only Windows installation discovery.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_protocol::dlc::DlcId;
use rr_system::{
    InstallationDiscovery, ProcessInfo, STEAM_APP_ID, classify_processes,
    parse_installerdata_content_ids, parse_steam_appmanifest_depots,
    parse_steam_appmanifest_installdir, parse_steam_library_folders_vdf, scan_installed_dlcs,
};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-dlc-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn classifies_running_processes_case_insensitively() {
    let procs = vec![
        ProcessInfo {
            pid: 10,
            image_name: "explorer.exe".to_owned(),
        },
        ProcessInfo {
            pid: 20,
            image_name: "eadesktop.exe".to_owned(),
        },
        ProcessInfo {
            pid: 30,
            image_name: "NFS14.EXE".to_owned(),
        },
        ProcessInfo {
            pid: 40,
            image_name: "Steam.exe".to_owned(),
        },
    ];
    let status = classify_processes(&procs);
    assert!(status.game_running);
    assert_eq!(status.game_pids, vec![30]);
    assert!(status.ea_app_running);
    assert_eq!(status.ea_app_pids, vec![20]);
    assert!(status.steam_running);
    assert_eq!(status.steam_pids, vec![40]);
}

#[cfg(windows)]
#[test]
fn toolhelp_snapshot_detects_current_process() -> TestResult {
    let procs = rr_system::snapshot_running_processes()?;
    let current_pid = std::process::id();
    assert!(procs.iter().any(|p| p.pid == current_pid));
    Ok(())
}

#[test]
fn parses_steam_vdf_and_appmanifest_fixtures() {
    let vdf = r#"
    "libraryfolders"
    {
        "0"
        {
            "path" "C:\\Program Files (x86)\\Steam"
        }
        "1"
        {
            "path" "D:\\SteamLibrary"
        }
        "2"
        {
            "path" "D:\\SteamLibrary"
        }
    }
    "#;
    let libs = parse_steam_library_folders_vdf(vdf);
    assert_eq!(
        libs,
        vec![
            PathBuf::from(r"C:\Program Files (x86)\Steam"),
            PathBuf::from(r"D:\SteamLibrary"),
        ]
    );

    let acf = r#"
    "AppState"
    {
        "appid" "1262600"
        "installdir" "Need for Speed Rivals"
        "InstalledDepots"
        {
            "1262601"
            {
                "manifest" "111"
            }
            "1262602"
            {
                "manifest" "222"
            }
        }
    }
    "#;
    assert_eq!(
        parse_steam_appmanifest_installdir(acf).as_deref(),
        Some("Need for Speed Rivals")
    );
    assert_eq!(
        parse_steam_appmanifest_depots(acf),
        vec!["1262601", "1262602"]
    );
}

#[test]
fn dlc_scanner_detects_complete_edition_and_dlc_subfolder_offers() -> TestResult {
    let tmp = TempDir::new("complete")?;
    let game_dir = tmp.0.join("game");
    let installer_dir = game_dir.join("__Installer");
    let dlc_sub = installer_dir.join("dlc").join("overwatch_bonus");
    let steam_lib = tmp.0.join("SteamLib");
    fs::create_dir_all(&dlc_sub)?;
    fs::create_dir_all(steam_lib.join("steamapps"))?;

    let xml = r"
    <game>
      <contentIDs>
        <contentID>1004776</contentID>
        <contentID>1012933</contentID>
        <contentID>1012934</contentID>
        <contentID>1012935</contentID>
        <contentID>1013163</contentID>
        <contentID>1015289</contentID>
        <contentID>1015290</contentID>
        <contentID>1015292</contentID>
      </contentIDs>
    </game>
    ";
    assert_eq!(parse_installerdata_content_ids(xml).len(), 8);
    fs::write(installer_dir.join("installerdata.xml"), xml)?;
    fs::write(
        dlc_sub.join("manifest.xml"),
        "<offer>Origin.OFR.50.0000421</offer>",
    )?;
    fs::write(
        steam_lib
            .join("steamapps")
            .join(format!("appmanifest_{STEAM_APP_ID}.acf")),
        "\"AppState\"\n{\n\"InstalledDepots\"\n{\n\"1262601\"\n{\n\"manifest\" \"1\"\n}\n}\n}\n",
    )?;

    let report = scan_installed_dlcs(&game_dir, &[steam_lib]);
    assert!(report.complete_edition_detected);
    assert!(report.inventory.contains(DlcId::Timesavers));
    assert!(report.inventory.contains(DlcId::Overwatch));
    assert_eq!(report.steam_depot_ids, vec!["1262601"]);
    assert!(
        report
            .offer_ids
            .contains(&"Origin.OFR.50.0000421".to_owned())
    );
    assert!(
        report
            .handshake_dlc_tags
            .contains(&"ONLINE_ACCESS".to_owned())
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn installation_discovery_resolves_documents_dir_cleanly() {
    let found = InstallationDiscovery::discover();
    assert!(!found.documents_dir.as_os_str().is_empty());
    assert!(found.saves_dir.starts_with(&found.documents_dir));
}
