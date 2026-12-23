//! Locale-independent Windows Defender Firewall rule management backed by COM
//! (`INetFwPolicy2` / `INetFwRules`) on Windows and a clean testable trait backend.

#[cfg(windows)]
pub mod win_com;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::SystemError;

/// Prefix shared by every rule managed by Rivals Revive.
pub const FIREWALL_RULE_PREFIX: &str = "Rivals Revive - ";
/// Grouping label assigned to all managed Windows Defender Firewall rules.
pub const FIREWALL_RULE_GROUP: &str = "Rivals Revive";

/// Inbound rule name allowing `rr-app` `iroh` QUIC/UDP traffic.
pub const RULE_APP_IROH_UDP_IN: &str = "Rivals Revive - App iroh UDP In";
/// Outbound rule name allowing `rr-app` `iroh` QUIC/UDP traffic.
pub const RULE_APP_IROH_UDP_OUT: &str = "Rivals Revive - App iroh UDP Out";
/// Inbound rule name allowing `NFS14.exe` local gameplay UDP `3659`.
pub const RULE_GAME_UDP_IN: &str = "Rivals Revive - NFS Rivals UDP 3659 In";
/// Outbound rule name allowing `NFS14.exe` local gameplay UDP `3659`.
pub const RULE_GAME_UDP_OUT: &str = "Rivals Revive - NFS Rivals UDP 3659 Out";
/// Gameplay UDP port used by `DirtySDK` in Need for Speed Rivals.
pub const GAMEPLAY_UDP_PORT_STR: &str = "3659";

/// Transport protocol selector for a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallProtocol {
    /// UDP (IANA 17).
    Udp,
    /// TCP (IANA 6).
    Tcp,
    /// Any protocol (256).
    Any,
}

/// Traffic direction selector for a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallDirection {
    /// Incoming traffic (`NET_FW_RULE_DIR_IN`).
    Inbound,
    /// Outgoing traffic (`NET_FW_RULE_DIR_OUT`).
    Outbound,
}

/// Declarative specification of one managed Windows Defender Firewall rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRuleSpec {
    /// Unique rule name (always prefixed by [`FIREWALL_RULE_PREFIX`]).
    pub name: String,
    /// Grouping label displayed in Windows Defender Firewall.
    pub grouping: String,
    /// Description shown to administrators.
    pub description: String,
    /// Absolute path to the authorized executable.
    pub application_path: PathBuf,
    /// Allowed transport protocol.
    pub protocol: FirewallProtocol,
    /// Rule direction (inbound or outbound).
    pub direction: FirewallDirection,
    /// Optional local port filter (e.g. `Some("3659")`), `None` for any port (`iroh`).
    pub local_ports: Option<String>,
    /// Whether the rule must be enabled.
    pub enabled: bool,
}

/// Executable targets whose rules are managed by Rivals Revive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallTargets {
    /// Path to the `rr-app` executable (`iroh` QUIC/UDP P2P and DERP).
    pub app_exe: PathBuf,
    /// Optional path to `NFS14.exe` (local gameplay `UDP 3659`).
    pub game_exe: Option<PathBuf>,
}

impl FirewallTargets {
    /// Expands `self` into the canonical set of managed firewall rules.
    #[must_use]
    pub fn desired_rules(&self) -> Vec<FirewallRuleSpec> {
        let mut rules = vec![
            FirewallRuleSpec {
                name: RULE_APP_IROH_UDP_IN.to_owned(),
                grouping: FIREWALL_RULE_GROUP.to_owned(),
                description: "Allows Rivals Revive encrypted iroh QUIC/UDP P2P traffic (inbound)."
                    .to_owned(),
                application_path: self.app_exe.clone(),
                protocol: FirewallProtocol::Udp,
                direction: FirewallDirection::Inbound,
                local_ports: None,
                enabled: true,
            },
            FirewallRuleSpec {
                name: RULE_APP_IROH_UDP_OUT.to_owned(),
                grouping: FIREWALL_RULE_GROUP.to_owned(),
                description: "Allows Rivals Revive encrypted iroh QUIC/UDP P2P traffic (outbound)."
                    .to_owned(),
                application_path: self.app_exe.clone(),
                protocol: FirewallProtocol::Udp,
                direction: FirewallDirection::Outbound,
                local_ports: None,
                enabled: true,
            },
        ];

        if let Some(game_exe) = &self.game_exe {
            rules.push(FirewallRuleSpec {
                name: RULE_GAME_UDP_IN.to_owned(),
                grouping: FIREWALL_RULE_GROUP.to_owned(),
                description: "Allows Need for Speed Rivals local gameplay UDP 3659 (inbound)."
                    .to_owned(),
                application_path: game_exe.clone(),
                protocol: FirewallProtocol::Udp,
                direction: FirewallDirection::Inbound,
                local_ports: Some(GAMEPLAY_UDP_PORT_STR.to_owned()),
                enabled: true,
            });
            rules.push(FirewallRuleSpec {
                name: RULE_GAME_UDP_OUT.to_owned(),
                grouping: FIREWALL_RULE_GROUP.to_owned(),
                description: "Allows Need for Speed Rivals local gameplay UDP 3659 (outbound)."
                    .to_owned(),
                application_path: game_exe.clone(),
                protocol: FirewallProtocol::Udp,
                direction: FirewallDirection::Outbound,
                local_ports: Some(GAMEPLAY_UDP_PORT_STR.to_owned()),
                enabled: true,
            });
        }

        rules
    }
}

/// Snapshot of an existing firewall rule read from the OS backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingFirewallRule {
    /// Rule name.
    pub name: String,
    /// Configured executable path, if any.
    pub application_path: Option<String>,
    /// Configured transport protocol.
    pub protocol: FirewallProtocol,
    /// Configured direction.
    pub direction: FirewallDirection,
    /// Configured local port string, if any.
    pub local_ports: Option<String>,
    /// Whether the rule is currently enabled.
    pub enabled: bool,
    /// `true` when the rule action is `ALLOW`.
    pub allow_action: bool,
}

/// Compliance status comparing one desired rule against the OS firewall state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleCompliance {
    /// Rule exists, is enabled, allows traffic, and matches path/protocol/direction/ports.
    Configured,
    /// Rule does not exist yet.
    Missing,
    /// Rule exists with matching settings but is currently disabled.
    Disabled,
    /// Rule exists but targets a different executable path.
    OutdatedPath {
        /// Currently registered executable path, if any.
        actual: Option<String>,
    },
    /// Rule exists with mismatched protocol, direction, port, or block action.
    WrongConfig,
}

/// Inspection outcome for one desired rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleInspection {
    /// Expected rule specification.
    pub spec: FirewallRuleSpec,
    /// Current compliance status.
    pub compliance: RuleCompliance,
}

/// Full read-only report of Rivals Revive's Windows Defender Firewall posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallStatusReport {
    /// `true` if at least one firewall profile (Domain, Private, or Public) is enabled.
    pub any_profile_enabled: bool,
    /// `true` when every desired rule is [`RuleCompliance::Configured`].
    pub all_configured: bool,
    /// Detailed status for each desired rule.
    pub rules: Vec<RuleInspection>,
}

/// Abstraction over Windows Defender Firewall (`INetFwPolicy2` in production, mocks in tests).
pub trait FirewallBackend: fmt::Debug + Send + Sync {
    /// Returns `true` if Domain, Private, or Public firewall protection is active.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if querying firewall profiles fails.
    fn any_profile_enabled(&self) -> Result<bool, SystemError>;

    /// Looks up a single firewall rule by exact name.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if querying the rule fails.
    fn get_rule(&self, name: &str) -> Result<Option<ExistingFirewallRule>, SystemError>;

    /// Lists all firewall rules whose names start with `prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if enumerating firewall rules fails.
    fn list_rules_with_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<ExistingFirewallRule>, SystemError>;

    /// Creates or replaces a firewall rule matching `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::ElevationRequired`] or [`SystemError::FirewallCom`] on failure.
    fn upsert_rule(&self, spec: &FirewallRuleSpec) -> Result<(), SystemError>;

    /// Removes a rule by exact name, returning `true` if a rule was deleted.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::ElevationRequired`] or [`SystemError::FirewallCom`] on failure.
    fn remove_rule(&self, name: &str) -> Result<bool, SystemError>;
}

/// High-level locale-independent firewall manager.
#[derive(Debug)]
pub struct FirewallManager<B: FirewallBackend> {
    backend: B,
}

impl<B: FirewallBackend> FirewallManager<B> {
    /// Creates a manager backed by `backend`.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Reads the current compliance report for `targets` without changing any rules.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if querying the OS firewall fails.
    pub fn inspect(&self, targets: &FirewallTargets) -> Result<FirewallStatusReport, SystemError> {
        let any_profile_enabled = self.backend.any_profile_enabled()?;
        let desired = targets.desired_rules();
        let mut inspections = Vec::with_capacity(desired.len());

        for spec in desired {
            let existing = self.backend.get_rule(&spec.name)?;
            let compliance = evaluate_compliance(&spec, existing.as_ref());
            inspections.push(RuleInspection { spec, compliance });
        }

        let all_configured = inspections
            .iter()
            .all(|r| r.compliance == RuleCompliance::Configured);
        Ok(FirewallStatusReport {
            any_profile_enabled,
            all_configured,
            rules: inspections,
        })
    }

    /// Idempotently creates or updates every non-compliant rule for `targets`,
    /// then returns a refreshed compliance report.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if inspecting or writing firewall rules fails.
    pub fn ensure_rules(
        &self,
        targets: &FirewallTargets,
    ) -> Result<FirewallStatusReport, SystemError> {
        let current = self.inspect(targets)?;
        for item in current.rules {
            if item.compliance != RuleCompliance::Configured {
                self.backend.upsert_rule(&item.spec)?;
            }
        }
        self.inspect(targets)
    }

    /// Deletes every firewall rule whose name starts with [`FIREWALL_RULE_PREFIX`]
    /// and returns the number of removed rules.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if enumerating or deleting rules fails.
    pub fn remove_managed_rules(&self) -> Result<usize, SystemError> {
        let rules = self.backend.list_rules_with_prefix(FIREWALL_RULE_PREFIX)?;
        let mut removed = 0usize;
        for rule in rules {
            if self.backend.remove_rule(&rule.name)? {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(windows)]
impl FirewallManager<win_com::WinComFirewallBackend> {
    /// Creates a manager wired directly to Windows Defender Firewall COM (`INetFwPolicy2`).
    #[must_use]
    pub const fn windows_defender() -> Self {
        Self::new(win_com::WinComFirewallBackend)
    }
}

fn evaluate_compliance(
    spec: &FirewallRuleSpec,
    existing: Option<&ExistingFirewallRule>,
) -> RuleCompliance {
    let Some(rule) = existing else {
        return RuleCompliance::Missing;
    };

    let expected_path = normalize_path(&spec.application_path);
    let actual_path = rule
        .application_path
        .as_deref()
        .map(|p| normalize_path(Path::new(p)));
    if actual_path.as_deref() != Some(expected_path.as_str()) {
        return RuleCompliance::OutdatedPath {
            actual: rule.application_path.clone(),
        };
    }

    if !rule.allow_action
        || rule.protocol != spec.protocol
        || rule.direction != spec.direction
        || !ports_match(spec.local_ports.as_deref(), rule.local_ports.as_deref())
    {
        return RuleCompliance::WrongConfig;
    }

    if !rule.enabled {
        return RuleCompliance::Disabled;
    }

    RuleCompliance::Configured
}

fn normalize_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let trimmed = raw.trim().trim_matches('"');
    #[cfg(windows)]
    {
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_owned()
    }
}

fn ports_match(expected: Option<&str>, actual: Option<&str>) -> bool {
    let norm = |value: Option<&str>| match value.map(str::trim) {
        None | Some("" | "*") => None,
        Some(v) => Some(v.to_ascii_lowercase()),
    };
    norm(expected) == norm(actual)
}
