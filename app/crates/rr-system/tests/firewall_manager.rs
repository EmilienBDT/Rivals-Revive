//! Unit tests for [`rr_system::FirewallManager`] using a mock backend plus a
//! read-only live Windows Defender Firewall COM smoke check on Windows.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rr_system::{
    ExistingFirewallRule, FIREWALL_RULE_PREFIX, FirewallBackend, FirewallDirection,
    FirewallManager, FirewallProtocol, FirewallRuleSpec, FirewallTargets, RULE_APP_IROH_UDP_IN,
    RULE_GAME_UDP_IN, RuleCompliance, SystemError,
};

type TestResult = Result<(), Box<dyn Error>>;

#[derive(Debug, Default)]
struct MockState {
    enabled: bool,
    rules: BTreeMap<String, ExistingFirewallRule>,
    fail_writes_with_elevation: bool,
}

#[derive(Debug, Clone)]
struct MockFirewallBackend {
    state: Arc<Mutex<MockState>>,
}

impl MockFirewallBackend {
    fn new(enabled: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState {
                enabled,
                rules: BTreeMap::new(),
                fail_writes_with_elevation: false,
            })),
        }
    }
}

impl FirewallBackend for MockFirewallBackend {
    fn any_profile_enabled(&self) -> Result<bool, SystemError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| SystemError::Internal("mock lock poisoned".to_owned()))?;
        Ok(guard.enabled)
    }

    fn get_rule(&self, name: &str) -> Result<Option<ExistingFirewallRule>, SystemError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| SystemError::Internal("mock lock poisoned".to_owned()))?;
        Ok(guard.rules.get(name).cloned())
    }

    fn list_rules_with_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<ExistingFirewallRule>, SystemError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| SystemError::Internal("mock lock poisoned".to_owned()))?;
        Ok(guard
            .rules
            .values()
            .filter(|r| r.name.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn upsert_rule(&self, spec: &FirewallRuleSpec) -> Result<(), SystemError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| SystemError::Internal("mock lock poisoned".to_owned()))?;
        if guard.fail_writes_with_elevation {
            return Err(SystemError::ElevationRequired {
                action: "modify firewall rules".to_owned(),
            });
        }
        guard.rules.insert(
            spec.name.clone(),
            ExistingFirewallRule {
                name: spec.name.clone(),
                application_path: Some(spec.application_path.to_string_lossy().into_owned()),
                protocol: spec.protocol,
                direction: spec.direction,
                local_ports: spec.local_ports.clone(),
                enabled: spec.enabled,
                allow_action: true,
            },
        );
        Ok(())
    }

    fn remove_rule(&self, name: &str) -> Result<bool, SystemError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| SystemError::Internal("mock lock poisoned".to_owned()))?;
        Ok(guard.rules.remove(name).is_some())
    }
}

#[test]
fn mock_backend_full_lifecycle_missing_create_outdated_disabled_and_cleanup() -> TestResult {
    let backend = MockFirewallBackend::new(true);
    {
        let mut st = backend.state.lock().map_err(|_| "lock poisoned")?;
        // Unrelated rule must survive cleanup.
        st.rules.insert(
            "Other App Rule".to_owned(),
            ExistingFirewallRule {
                name: "Other App Rule".to_owned(),
                application_path: Some(r"C:\Other\app.exe".to_owned()),
                protocol: FirewallProtocol::Tcp,
                direction: FirewallDirection::Inbound,
                local_ports: Some("443".to_owned()),
                enabled: true,
                allow_action: true,
            },
        );
    }

    let mgr = FirewallManager::new(backend.clone());
    let targets = FirewallTargets {
        app_exe: PathBuf::from(r"C:\Apps\RivalsRevive\rr-app.exe"),
        game_exe: Some(PathBuf::from(r"C:\Jeux\NFS Rivals\NFS14.exe")),
    };

    let initial = mgr.inspect(&targets)?;
    assert!(initial.any_profile_enabled);
    assert!(!initial.all_configured);
    assert_eq!(initial.rules.len(), 4);
    assert!(
        initial
            .rules
            .iter()
            .all(|r| r.compliance == RuleCompliance::Missing)
    );

    let created = mgr.ensure_rules(&targets)?;
    assert!(created.all_configured);

    // Simulate moved app executable and disabled game rule.
    {
        let mut st = backend.state.lock().map_err(|_| "lock poisoned")?;
        if let Some(rule) = st.rules.get_mut(RULE_APP_IROH_UDP_IN) {
            rule.application_path = Some(r"C:\OldPath\rr-app.exe".to_owned());
        }
        if let Some(rule) = st.rules.get_mut(RULE_GAME_UDP_IN) {
            rule.enabled = false;
        }
    }

    let drift = mgr.inspect(&targets)?;
    assert!(!drift.all_configured);
    assert!(drift.rules.iter().any(|r| matches!(
        (&r.spec.name, &r.compliance),
        (n, RuleCompliance::OutdatedPath { .. }) if n == RULE_APP_IROH_UDP_IN
    )));
    assert!(
        drift.rules.iter().any(|r| {
            r.spec.name == RULE_GAME_UDP_IN && r.compliance == RuleCompliance::Disabled
        })
    );

    let repaired = mgr.ensure_rules(&targets)?;
    assert!(repaired.all_configured);

    let removed = mgr.remove_managed_rules()?;
    assert_eq!(removed, 4);
    assert!(backend.get_rule("Other App Rule")?.is_some());
    assert_eq!(backend.list_rules_with_prefix(FIREWALL_RULE_PREFIX)?, []);
    Ok(())
}

#[test]
fn mock_backend_surfaces_elevation_required_clearly() -> TestResult {
    let backend = MockFirewallBackend::new(true);
    {
        let mut st = backend.state.lock().map_err(|_| "lock poisoned")?;
        st.fail_writes_with_elevation = true;
    }

    let mgr = FirewallManager::new(backend);
    let targets = FirewallTargets {
        app_exe: PathBuf::from(r"C:\Apps\rr-app.exe"),
        game_exe: None,
    };

    let err = mgr.ensure_rules(&targets);
    match err {
        Err(sys_err @ SystemError::ElevationRequired { .. }) => {
            assert!(sys_err.is_user_fixable());
            assert!(sys_err.user_summary().contains("Administrator"));
        }
        other => return Err(format!("expected ElevationRequired, got {other:?}").into()),
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_defender_com_inspect_is_locale_independent_and_read_only() -> TestResult {
    let mgr = FirewallManager::windows_defender();
    let targets = FirewallTargets {
        app_exe: std::env::current_exe()?,
        game_exe: None,
    };
    let report = mgr.inspect(&targets)?;
    assert_eq!(report.rules.len(), 2);
    Ok(())
}
