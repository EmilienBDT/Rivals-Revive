//! Windows OS integration layer: atomic `hosts` redirection (`127.0.0.1`),
//! locale-independent Defender Firewall COM rules, fast process inspection,
//! EA App / career save / DLC discovery, single-instance guard, UAC /
//! Built-in Administrator support, and auto-updater.

#![deny(unsafe_code)]

pub mod discovery;
pub mod dlc_scan;
pub mod ea_identity;
pub mod error;
pub mod firewall;
pub mod hosts;
pub mod process;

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
pub use process::{
    EA_APP_IMAGE, GAME_IMAGE_X64, GAME_IMAGE_X86, ProcessInfo, ProcessMonitorStatus, STEAM_IMAGE,
    classify_processes, inspect_running_processes, snapshot_running_processes,
};

#[cfg(test)]
mod tests {
    #[test]
    fn system_core_links() {
        assert_eq!(rr_core::APP_NAME, "Rivals Revive");
    }
}
