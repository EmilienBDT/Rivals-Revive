//! Windows OS integration layer: atomic `hosts` redirection (`127.0.0.1`),
//! locale-independent Defender Firewall COM rules, EA App / career save / DLC
//! discovery, single-instance guard, UAC / Built-in Administrator support, and
//! auto-updater.

#![deny(unsafe_code)]

pub mod error;
pub mod firewall;
pub mod hosts;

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

#[cfg(test)]
mod tests {
    #[test]
    fn system_core_links() {
        assert_eq!(rr_core::APP_NAME, "Rivals Revive");
    }
}
