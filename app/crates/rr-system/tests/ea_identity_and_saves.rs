//! Tests for EA App identity resolution, masked/unmasked `EADesktopVerbose.log`
//! parsing, career save disambiguation, and daily rotating save backups.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_system::{
    IdentitySource, MAX_SAVE_BACKUPS, SaveBackupOutcome, SaveFileKind, backup_career_saves_for_day,
    list_save_backup_dirs, parse_ea_profile_from_text, resolve_ea_identity,
};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-ea-{label}-{}-{nanos}-{seq}",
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
fn resolves_unmasked_ea_profile_and_filters_other_accounts() -> TestResult {
    let tmp = TempDir::new("unmasked")?;
    let ea_dir = tmp.0.join("ea");
    let logs_dir = ea_dir.join("Logs");
    let saves_dir = tmp.0.join("saves");
    fs::create_dir_all(&logs_dir)?;
    fs::create_dir_all(&saves_dir)?;

    fs::write(ea_dir.join("user_main.ini"), "user.userid=1012917074704\n")?;
    fs::write(
        logs_dir.join("EADesktopVerbose.log"),
        concat!(
            "<GetProfileResponse UserId=\"1012917074704\" PersonaId=\"1006431274704\" Persona=\"EBONIGHT &amp; Co\"/>\n",
            "<GetProfileResponse UserId=\"9999999911111\" PersonaId=\"8888888811111\" Persona=\"OtherUser\"/>\n",
        ),
    )?;
    fs::write(saves_dir.join("1006431274704.sav"), b"save")?;
    fs::write(saves_dir.join("1100944155289.sav"), b"synthetic")?;
    fs::write(saves_dir.join("1012917074704.sav"), b"account")?;

    let resolved = resolve_ea_identity(&ea_dir, &logs_dir, &saves_dir, None);
    assert_eq!(resolved.ea_account_id.as_deref(), Some("1012917074704"));
    assert_eq!(
        resolved.ea_default_nickname.as_deref(),
        Some("EBONIGHT & Co")
    );
    assert_eq!(resolved.career_save_id, Some(1_006_431_274_704));
    assert_eq!(resolved.source, IdentitySource::EaAppProfile);
    assert!(!resolved.ambiguous);

    let find = |id: i64| resolved.save_candidates.iter().find(|c| c.id == id);
    assert_eq!(
        find(1_006_431_274_704).map(|c| c.kind),
        Some(SaveFileKind::Career)
    );
    assert_eq!(
        find(1_100_944_155_289).map(|c| c.kind),
        Some(SaveFileKind::Synthetic)
    );
    assert_eq!(
        find(1_012_917_074_704).map(|c| c.kind),
        Some(SaveFileKind::Account)
    );
    Ok(())
}

#[test]
fn handles_masked_hash_ids_keeps_nickname_and_falls_back_to_suffix_and_single_save() -> TestResult {
    // 1. Masked newest + unmasked older in same log
    let mixed = concat!(
        "<GetProfileResponse UserId=\"1012917074704\" PersonaId=\"1006431274704\" Persona=\"OldNick\"/>\n",
        "<GetProfileResponse UserId=\"####\" PersonaId=\"####\" Persona=\"NewNick\"/>\n",
    );
    let entry = parse_ea_profile_from_text(mixed, Some(1_012_917_074_704))
        .ok_or("expected parsed profile")?;
    assert_eq!(entry.persona_id, Some(1_006_431_274_704));
    assert_eq!(entry.persona_name, "NewNick");

    // 2. Fully masked log -> suffix fallback
    let tmp = TempDir::new("masked-suffix")?;
    let ea_dir = tmp.0.join("ea");
    let logs_dir = ea_dir.join("Logs");
    let saves_dir = tmp.0.join("saves");
    fs::create_dir_all(&logs_dir)?;
    fs::create_dir_all(&saves_dir)?;

    fs::write(ea_dir.join("user_a.ini"), "user.userid=1012917074704\n")?;
    fs::write(
        logs_dir.join("EADesktopVerbose.log"),
        "<GetProfileResponse UserId=\"####\" PersonaId=\"####\" Persona=\"MaskedNick\"/>\n",
    )?;
    fs::write(saves_dir.join("1006431274704.sav"), b"own-save")?;

    let suffix_res = resolve_ea_identity(&ea_dir, &logs_dir, &saves_dir, None);
    assert_eq!(
        suffix_res.ea_default_nickname.as_deref(),
        Some("MaskedNick")
    );
    assert_eq!(suffix_res.career_save_id, Some(1_006_431_274_704));
    assert_eq!(suffix_res.source, IdentitySource::AccountSuffixMatch);

    // 3. No suffix match, single authentic career save on disk
    fs::remove_file(saves_dir.join("1006431274704.sav"))?;
    fs::write(saves_dir.join("1802434674.sav"), b"only-career")?;
    let single_res = resolve_ea_identity(&ea_dir, &logs_dir, &saves_dir, None);
    assert_eq!(single_res.career_save_id, Some(1_802_434_674));
    assert_eq!(single_res.source, IdentitySource::SingleCareerSave);
    Ok(())
}

#[test]
fn manual_save_override_resolves_ambiguity_and_reports_missing_override() -> TestResult {
    let tmp = TempDir::new("ambiguity")?;
    let ea_dir = tmp.0.join("ea");
    let logs_dir = ea_dir.join("Logs");
    let saves_dir = tmp.0.join("saves");
    fs::create_dir_all(&logs_dir)?;
    fs::create_dir_all(&saves_dir)?;

    fs::write(ea_dir.join("user_a.ini"), "user.userid=1012917074704\n")?;
    fs::write(saves_dir.join("1803135129.sav"), b"career-1")?;
    fs::write(saves_dir.join("1803135130.sav"), b"career-2")?;

    let auto = resolve_ea_identity(&ea_dir, &logs_dir, &saves_dir, None);
    assert!(auto.ambiguous);
    assert_eq!(auto.source, IdentitySource::EaUserIdFallback);

    let chosen = resolve_ea_identity(&ea_dir, &logs_dir, &saves_dir, Some(1_803_135_130));
    assert!(!chosen.ambiguous);
    assert_eq!(chosen.career_save_id, Some(1_803_135_130));
    assert_eq!(chosen.source, IdentitySource::ChosenManual);
    assert_eq!(chosen.chosen_override_missing, None);

    let missing = resolve_ea_identity(&ea_dir, &logs_dir, &saves_dir, Some(9_999_999));
    assert_eq!(missing.chosen_override_missing, Some(9_999_999));
    assert_eq!(missing.source, IdentitySource::EaUserIdFallback);
    Ok(())
}

#[test]
fn daily_save_backup_skips_same_day_and_rotates_to_five_backups() -> TestResult {
    let tmp = TempDir::new("backup")?;
    let saves_dir = tmp.0.join("saves");
    let backup_root = tmp.0.join("save-backups");
    fs::create_dir_all(&saves_dir)?;
    fs::write(saves_dir.join("1006431274704.sav"), b"career-data")?;
    fs::write(saves_dir.join("PROFOPTS_profile"), b"options")?;

    let first = backup_career_saves_for_day(&saves_dir, &backup_root, "20261201")?;
    assert!(matches!(
        first,
        SaveBackupOutcome::Created {
            files_copied: 2,
            ..
        }
    ));

    let repeat = backup_career_saves_for_day(&saves_dir, &backup_root, "20261201")?;
    assert!(matches!(
        repeat,
        SaveBackupOutcome::AlreadyBackedUpToday { .. }
    ));

    for day in [
        "20261202", "20261203", "20261204", "20261205", "20261206", "20261207",
    ] {
        let out = backup_career_saves_for_day(&saves_dir, &backup_root, day)?;
        assert!(matches!(out, SaveBackupOutcome::Created { .. }));
    }

    let dirs = list_save_backup_dirs(&backup_root)?;
    assert_eq!(dirs.len(), MAX_SAVE_BACKUPS);
    let newest_name = dirs[0].file_name().and_then(|s| s.to_str()).unwrap_or("");
    assert!(newest_name.starts_with("20261207"));
    Ok(())
}
