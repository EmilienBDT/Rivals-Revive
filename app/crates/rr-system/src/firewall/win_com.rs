//! Windows Defender Firewall COM automation (`INetFwPolicy2` / `INetFwRules`).
//!
//! Using COM directly avoids shelling out to `netsh` and stays 100% independent
//! of the Windows display language.

#![allow(unsafe_code)]

use windows::Win32::Foundation::{E_ACCESSDENIED, RPC_E_CHANGED_MODE, VARIANT_BOOL};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_IP_PROTOCOL_ANY,
    NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN,
    NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
    NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, HRESULT, Interface};

use super::{
    ExistingFirewallRule, FirewallBackend, FirewallDirection, FirewallProtocol, FirewallRuleSpec,
};
use crate::error::SystemError;

const ERROR_FILE_NOT_FOUND_HR: HRESULT = HRESULT(0x8007_0002_u32.cast_signed());

/// Production [`FirewallBackend`] backed by Windows COM `INetFwPolicy2`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WinComFirewallBackend;

struct ComScope {
    should_uninit: bool,
}

impl ComScope {
    fn init() -> Result<Self, SystemError> {
        // SAFETY: Initializes COM apartment for the current thread with standard flags.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread already initialized COM in another apartment model (e.g. GUI STA).
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(SystemError::FirewallCom(format!(
                "CoInitializeEx failed: 0x{:08x}",
                hr.0
            )))
        }
    }
}

impl Drop for ComScope {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired strictly with a successful CoInitializeEx on this same thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

impl FirewallBackend for WinComFirewallBackend {
    fn any_profile_enabled(&self) -> Result<bool, SystemError> {
        let _com = ComScope::init()?;
        let policy = open_policy()?;
        let mut enabled = false;
        for profile in [
            NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC,
        ] {
            // SAFETY: `policy` is a valid initialized COM pointer.
            let flag = unsafe { policy.get_FirewallEnabled(profile) }
                .map_err(|e| map_com_error("read firewall profile state", &e))?;
            if flag.as_bool() {
                enabled = true;
            }
        }
        Ok(enabled)
    }

    fn get_rule(&self, name: &str) -> Result<Option<ExistingFirewallRule>, SystemError> {
        let _com = ComScope::init()?;
        let rules = open_rules()?;
        let bname = BSTR::from(name);
        // SAFETY: `rules` and `bname` are valid for the duration of the COM call.
        match unsafe { rules.Item(&bname) } {
            Ok(rule) => Ok(Some(read_rule(&rule)?)),
            Err(err) if err.code() == ERROR_FILE_NOT_FOUND_HR => Ok(None),
            Err(err) => Err(map_com_error("inspect firewall rule", &err)),
        }
    }

    fn list_rules_with_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<ExistingFirewallRule>, SystemError> {
        let _com = ComScope::init()?;
        let rules = open_rules()?;
        // SAFETY: `_NewEnum` returns a valid COM `IUnknown` supporting `IEnumVARIANT`.
        let enum_unk = unsafe { rules._NewEnum() }
            .map_err(|e| map_com_error("enumerate firewall rules", &e))?;
        let enumerator: IEnumVARIANT = enum_unk
            .cast()
            .map_err(|e| map_com_error("cast firewall enumerator", &e))?;

        let mut matched = Vec::new();
        loop {
            let mut variant = [VARIANT::default()];
            let mut fetched = 0u32;
            // SAFETY: `variant` has space for 1 element and `fetched` is valid.
            let hr = unsafe { enumerator.Next(&mut variant, &raw mut fetched) };
            if hr.is_err() || fetched == 0 {
                break;
            }
            if let Ok(dispatch) = windows::Win32::System::Com::IDispatch::try_from(&variant[0])
                && let Ok(rule) = dispatch.cast::<INetFwRule>()
                && let Ok(parsed) = read_rule(&rule)
                && parsed.name.starts_with(prefix)
            {
                matched.push(parsed);
            }
        }
        Ok(matched)
    }

    fn upsert_rule(&self, spec: &FirewallRuleSpec) -> Result<(), SystemError> {
        let _com = ComScope::init()?;
        let rules = open_rules()?;
        let bname = BSTR::from(spec.name.as_str());

        // Remove any stale definition first so path/port updates apply cleanly.
        // SAFETY: Valid COM call; missing rule (`ERROR_FILE_NOT_FOUND`) is ignored.
        if let Err(err) = unsafe { rules.Remove(&bname) }
            && err.code() != ERROR_FILE_NOT_FOUND_HR
        {
            return Err(map_com_error(
                "update Windows Defender Firewall rules",
                &err,
            ));
        }

        // SAFETY: Creates a standard `NetFwRule` COM object.
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_ALL) }
            .map_err(|e| map_com_error("create firewall rule object", &e))?;

        let app_str = spec.application_path.to_string_lossy();
        let proto = protocol_to_com(spec.protocol);
        let dir = direction_to_com(spec.direction);
        let enabled = VARIANT_BOOL::from(spec.enabled);

        // SAFETY: Setting typed properties on a freshly constructed valid `INetFwRule`.
        unsafe {
            rule.SetName(&bname)
                .map_err(|e| map_com_error("set firewall rule name", &e))?;
            rule.SetGrouping(&BSTR::from(spec.grouping.as_str()))
                .map_err(|e| map_com_error("set firewall rule group", &e))?;
            rule.SetDescription(&BSTR::from(spec.description.as_str()))
                .map_err(|e| map_com_error("set firewall rule description", &e))?;
            rule.SetApplicationName(&BSTR::from(app_str.as_ref()))
                .map_err(|e| map_com_error("set firewall application path", &e))?;
            rule.SetProtocol(proto)
                .map_err(|e| map_com_error("set firewall protocol", &e))?;
            rule.SetDirection(dir)
                .map_err(|e| map_com_error("set firewall direction", &e))?;
            if let Some(ports) = &spec.local_ports {
                rule.SetLocalPorts(&BSTR::from(ports.as_str()))
                    .map_err(|e| map_com_error("set firewall local ports", &e))?;
            }
            rule.SetAction(NET_FW_ACTION_ALLOW)
                .map_err(|e| map_com_error("set firewall rule action", &e))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| map_com_error("set firewall rule profiles", &e))?;
            rule.SetEnabled(enabled)
                .map_err(|e| map_com_error("enable firewall rule", &e))?;
            rules
                .Add(&rule)
                .map_err(|e| map_com_error("add Windows Defender Firewall rule", &e))?;
        }
        Ok(())
    }

    fn remove_rule(&self, name: &str) -> Result<bool, SystemError> {
        let _com = ComScope::init()?;
        let rules = open_rules()?;
        let bname = BSTR::from(name);

        // SAFETY: Valid COM lookup to report accurately whether the rule existed.
        match unsafe { rules.Item(&bname) } {
            Ok(_) => {}
            Err(err) if err.code() == ERROR_FILE_NOT_FOUND_HR => return Ok(false),
            Err(err) => return Err(map_com_error("check firewall rule before removal", &err)),
        }

        // SAFETY: Valid COM removal for the existing rule name.
        unsafe { rules.Remove(&bname) }
            .map_err(|e| map_com_error("remove Windows Defender Firewall rule", &e))?;
        Ok(true)
    }
}

fn open_policy() -> Result<INetFwPolicy2, SystemError> {
    // SAFETY: Standard instantiation of the Windows Defender Firewall policy COM class.
    unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL) }
        .map_err(|e| map_com_error("open Windows Defender Firewall policy", &e))
}

fn open_rules() -> Result<INetFwRules, SystemError> {
    let policy = open_policy()?;
    // SAFETY: Valid COM call on an initialized `INetFwPolicy2`.
    unsafe { policy.Rules() }
        .map_err(|e| map_com_error("access Windows Defender Firewall rules", &e))
}

fn read_rule(rule: &INetFwRule) -> Result<ExistingFirewallRule, SystemError> {
    // SAFETY: All getters operate on a valid `INetFwRule` COM pointer.
    unsafe {
        let name = rule
            .Name()
            .map_err(|e| map_com_error("read firewall rule name", &e))?
            .to_string();
        let application_path = rule
            .ApplicationName()
            .ok()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
        let protocol = com_to_protocol(
            rule.Protocol()
                .map_err(|e| map_com_error("read firewall rule protocol", &e))?,
        );
        let direction = com_to_direction(
            rule.Direction()
                .map_err(|e| map_com_error("read firewall rule direction", &e))?,
        );
        let local_ports = rule
            .LocalPorts()
            .ok()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
        let enabled = rule
            .Enabled()
            .map_err(|e| map_com_error("read firewall rule enabled flag", &e))?
            .as_bool();
        let action = rule
            .Action()
            .map_err(|e| map_com_error("read firewall rule action", &e))?;
        Ok(ExistingFirewallRule {
            name,
            application_path,
            protocol,
            direction,
            local_ports,
            enabled,
            allow_action: action == NET_FW_ACTION_ALLOW,
        })
    }
}

fn protocol_to_com(protocol: FirewallProtocol) -> i32 {
    match protocol {
        FirewallProtocol::Udp => NET_FW_IP_PROTOCOL_UDP.0,
        FirewallProtocol::Tcp => NET_FW_IP_PROTOCOL_TCP.0,
        FirewallProtocol::Any => NET_FW_IP_PROTOCOL_ANY.0,
    }
}

fn com_to_protocol(code: i32) -> FirewallProtocol {
    if code == NET_FW_IP_PROTOCOL_UDP.0 {
        FirewallProtocol::Udp
    } else if code == NET_FW_IP_PROTOCOL_TCP.0 {
        FirewallProtocol::Tcp
    } else {
        FirewallProtocol::Any
    }
}

const fn direction_to_com(
    direction: FirewallDirection,
) -> windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIRECTION {
    match direction {
        FirewallDirection::Inbound => NET_FW_RULE_DIR_IN,
        FirewallDirection::Outbound => NET_FW_RULE_DIR_OUT,
    }
}

fn com_to_direction(
    dir: windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIRECTION,
) -> FirewallDirection {
    if dir == NET_FW_RULE_DIR_IN {
        FirewallDirection::Inbound
    } else {
        FirewallDirection::Outbound
    }
}

fn map_com_error(action: &str, err: &windows::core::Error) -> SystemError {
    if err.code() == E_ACCESSDENIED {
        SystemError::ElevationRequired {
            action: action.to_owned(),
        }
    } else {
        SystemError::FirewallCom(format!("{action}: {err}"))
    }
}
