//! Windows OS integration layer: atomic `hosts` redirection (`127.0.0.1`),
//! locale-independent Defender Firewall COM rules, fast process inspection,
//! EA App / career save / DLC discovery, single-instance guard, game launch
//! orchestration, UAC / Built-in Administrator support, OS preferences, and
//! secure auto-updater.

#![deny(unsafe_code)]

pub mod discovery;
pub mod dlc_scan;
pub mod ea_identity;
pub mod error;
pub mod firewall;
pub mod hosts;
pub mod launcher;
pub mod os_prefs;
pub mod privileges;
pub mod process;
pub mod single_instance;
pub mod updater;

pub use discovery::{
    GAME_EXE_X64, GAME_EXE_X86, InstallationDiscovery, SAVE_RELATIVE_SUBDIR, STEAM_APP_ID,
    parse_steam_appmanifest_installdir, parse_steam_library_folders_vdf, resolve_documents_dir,
    resolve_game_exe,
};
pub use dlc_scan::{
    DlcScanReport, extract_origin_offer_ids, parse_installerdata_content_ids,
    parse_steam_appmanifest_depots, scan_installed_dlcs,
};
pub use ea_identity::{
    ACCOUNT_SUFFIX_LEN, EA_LOG_FILES, EaIdentityResolution, EaProfileLogEntry, IdentitySource,
    MAX_SAVE_BACKUPS, SaveBackupOutcome, SaveFileCandidate, SaveFileKind,
    backup_career_saves_for_day, backup_career_saves_today, is_synthetic_uid,
    list_save_backup_dirs, parse_ea_profile_from_text, parse_ea_user_ids,
    read_ea_profile_from_logs, resolve_ea_identity, scan_save_files,
};
pub use error::SystemError;
pub use firewall::{
    ExistingFirewallRule, FIREWALL_RULE_GROUP, FIREWALL_RULE_PREFIX, FirewallBackend,
    FirewallDirection, FirewallManager, FirewallProtocol, FirewallRuleSpec, FirewallStatusReport,
    FirewallTargets, GAMEPLAY_UDP_PORT_STR, RULE_APP_IROH_UDP_IN, RULE_APP_IROH_UDP_OUT,
    RULE_GAME_UDP_IN, RULE_GAME_UDP_OUT, RuleCompliance, RuleInspection,
};
pub use hosts::{
    HostsEncoding, HostsEntry, HostsManager, HostsRedirectGuard, HostsRedirectStatus, LineEnding,
    MANAGED_BLOCK_END, MANAGED_BLOCK_START, MAX_HOSTS_BACKUPS, REDIRECTOR_HOSTNAME,
    decode_hosts_bytes, encode_hosts_bytes, validate_hostname,
};
pub use launcher::{
    DEFAULT_BASE_OFFER_ID, EA_URI_SCHEME, GameLaunchOptions, LaunchCommandPlan, LaunchPreflight,
    MAX_CUSTOM_ARGS_LEN, MAX_FPS_CAP, MIN_FPS_CAP, build_ea_launch_uri, build_effective_args,
    execute_launch_plan, parse_and_validate_args, percent_encode_query_value, plan_game_launch,
};
pub use os_prefs::{
    SystemTheme, detect_system_locale, detect_system_theme, normalize_locale_tag,
    theme_from_apps_use_light_dword,
};
pub use privileges::{
    DOMAIN_USER_RID_ADMIN, PrivilegeLevel, PrivilegeStatus, classify_privilege_signals,
    detect_privilege_status, relaunch_elevated,
};
pub use process::{
    EA_APP_IMAGE, GAME_IMAGE_X64, GAME_IMAGE_X86, ProcessInfo, ProcessMonitorStatus, STEAM_IMAGE,
    classify_processes, inspect_running_processes, snapshot_running_processes,
};
pub use single_instance::{
    DEFAULT_INSTANCE_MUTEX, DEFAULT_WAKE_EVENT, InstanceAcquisition, SingleInstanceGuard,
};
pub use updater::{
    DEFAULT_ASSET_SUFFIX, DEFAULT_CHECKSUM_ASSET, DEFAULT_RELEASES_API_URL,
    DEFAULT_UPDATER_TIMEOUT, MAX_RELEASE_MANIFEST_BYTES, MAX_UPDATE_BINARY_BYTES, ReleaseInfo,
    SemVer, UpdateCheckMode, UpdateCheckOutcome, UpdaterClient, UpdaterConfig, apply_staged_binary,
    backup_exe_path, cleanup_previous_update_backup, compute_file_sha256_hex, compute_sha256_hex,
    evaluate_update_decision, parse_sha256_from_sums, relaunch_updated_exe, verify_sha256_bytes,
    verify_sha256_file,
};

#[cfg(test)]
mod tests {
    #[test]
    fn system_core_links() {
        assert_eq!(rr_core::APP_NAME, "Rivals Revive");
    }
}
