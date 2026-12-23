//! Local listener port configuration, upfront availability checks, and
//! cross-platform identification of conflicting processes (`PID` + name).

use std::io::ErrorKind;
use std::net::{
    Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket,
};

use rr_network::HostUpstreamTargets;
use rr_protocol::blaze::{DEFAULT_BLAZE_PORT, DEFAULT_QOS_PORT, DEFAULT_REDIRECTOR_PORT};

use crate::error::{PortBlocker, PortProtocol, ServerError};

/// Local ports bound by `rr-server` (always loopback by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerPorts {
    /// EA `Redirector` `TCP` port (`42127`).
    pub redirector_tcp: u16,
    /// `Blaze` / `ByteVault` `TCP` port (`14219`).
    pub blaze_tcp: u16,
    /// `DirtySDK` `QoS` HTTP `TCP` port (`17502`).
    pub qos_http_tcp: u16,
    /// `DirtySDK` `QoS` primary UDP probe port (`17502`).
    pub qos_udp_primary: u16,
    /// `DirtySDK` `QoS` secondary UDP probe port (`17503`).
    pub qos_udp_secondary: u16,
}

impl Default for ServerPorts {
    fn default() -> Self {
        Self {
            redirector_tcp: DEFAULT_REDIRECTOR_PORT,
            blaze_tcp: DEFAULT_BLAZE_PORT,
            qos_http_tcp: DEFAULT_QOS_PORT,
            qos_udp_primary: DEFAULT_QOS_PORT,
            qos_udp_secondary: DEFAULT_QOS_PORT.saturating_add(1),
        }
    }
}

impl ServerPorts {
    /// Requests OS-assigned ephemeral ports (`0`) for isolated automated tests.
    #[must_use]
    pub const fn ephemeral() -> Self {
        Self {
            redirector_tcp: 0,
            blaze_tcp: 0,
            qos_http_tcp: 0,
            qos_udp_primary: 0,
            qos_udp_secondary: 0,
        }
    }
}

/// Actual resolved local socket addresses after binding all server listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundServerAddrs {
    /// Bound `Redirector` `TCP` address.
    pub redirector_tcp: SocketAddr,
    /// Bound `Blaze` / `ByteVault` `TCP` address.
    pub blaze_tcp: SocketAddr,
    /// Bound `QoS` HTTP `TCP` address.
    pub qos_http_tcp: SocketAddr,
    /// Bound `QoS` primary UDP address.
    pub qos_udp_primary: SocketAddr,
    /// Bound `QoS` secondary UDP address.
    pub qos_udp_secondary: SocketAddr,
}

impl BoundServerAddrs {
    /// Converts these bound listener addresses into [`HostUpstreamTargets`] for `rr-network`.
    #[must_use]
    pub const fn to_host_upstream_targets(
        self,
        gameplay_udp: Option<SocketAddr>,
    ) -> HostUpstreamTargets {
        HostUpstreamTargets {
            redirector_tcp: self.redirector_tcp,
            blaze_tcp: self.blaze_tcp,
            qos_http_tcp: self.qos_http_tcp,
            qos_udp_primary: self.qos_udp_primary,
            qos_udp_secondary: self.qos_udp_secondary,
            gameplay_udp,
        }
    }
}

/// Checks that every non-zero port in `ports` can be bound on `bind_ip` before
/// initializing certificates, `iroh`, or Worker registration.
///
/// # Errors
///
/// Returns [`ServerError::PortInUse`] enriched with blocker details when a port is occupied,
/// or [`ServerError::ListenerBind`] on other OS bind errors.
pub fn check_ports_available(bind_ip: Ipv4Addr, ports: ServerPorts) -> Result<(), ServerError> {
    for (port, proto) in [
        (ports.redirector_tcp, PortProtocol::Tcp),
        (ports.blaze_tcp, PortProtocol::Tcp),
        (ports.qos_http_tcp, PortProtocol::Tcp),
        (ports.qos_udp_primary, PortProtocol::Udp),
        (ports.qos_udp_secondary, PortProtocol::Udp),
    ] {
        if port == 0 {
            continue;
        }
        let addr = SocketAddrV4::new(bind_ip, port);
        let res = match proto {
            PortProtocol::Tcp => StdTcpListener::bind(addr).map(|_| ()),
            PortProtocol::Udp => StdUdpSocket::bind(addr).map(|_| ()),
        };
        if let Err(err) = res {
            if err.kind() == ErrorKind::AddrInUse {
                return Err(ServerError::PortInUse {
                    port,
                    protocol: proto,
                    blocker: identify_port_blocker(port, proto),
                });
            }
            return Err(ServerError::ListenerBind {
                port,
                protocol: proto,
                detail: err.to_string(),
            });
        }
    }
    Ok(())
}

/// Best-effort lookup of the process holding `port` for `protocol`.
#[must_use]
pub fn identify_port_blocker(port: u16, protocol: PortProtocol) -> Option<PortBlocker> {
    #[cfg(windows)]
    {
        identify_windows_blocker(port, protocol)
    }
    #[cfg(target_os = "linux")]
    {
        identify_linux_blocker(port, protocol)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (port, protocol);
        None
    }
}

#[cfg(windows)]
fn identify_windows_blocker(port: u16, protocol: PortProtocol) -> Option<PortBlocker> {
    let proto_arg = match protocol {
        PortProtocol::Tcp => "TCP",
        PortProtocol::Udp => "UDP",
    };
    let output = std::process::Command::new("netstat")
        .args(["-ano", "-p", proto_arg])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let pid = parse_windows_netstat_pid(&stdout, port)?;
    let process_name = query_windows_process_name(pid);
    Some(PortBlocker { pid, process_name })
}

#[cfg(windows)]
fn query_windows_process_name(pid: u32) -> Option<String> {
    let filter = format!("PID eq {pid}");
    let output = std::process::Command::new("tasklist")
        .args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_windows_tasklist_name(&stdout)
}

#[cfg(target_os = "linux")]
fn identify_linux_blocker(port: u16, protocol: PortProtocol) -> Option<PortBlocker> {
    let flag = match protocol {
        PortProtocol::Tcp => "-H -ltnp",
        PortProtocol::Udp => "-H -lunp",
    };
    let output = std::process::Command::new("ss")
        .args(flag.split_whitespace())
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_linux_ss_blocker(&stdout, port)
}

/// Parses `netstat -ano` output to find the `PID` listening on `port`.
#[must_use]
pub fn parse_windows_netstat_pid(output: &str, port: u16) -> Option<u32> {
    let needle = format!(":{port}");
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let local_addr = cols[1];
        if !local_addr.ends_with(&needle) {
            continue;
        }
        if let Some(pid_str) = cols.last()
            && let Ok(pid) = pid_str.parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

/// Parses one CSV line from `tasklist /FO CSV /NH` to extract the image name.
#[must_use]
pub fn parse_windows_tasklist_name(output: &str) -> Option<String> {
    let first_line = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    let trimmed = first_line.strip_prefix('"')?;
    let (name, _) = trimmed.split_once('"')?;
    if name.is_empty() {
        None
    } else {
        Some(name.to_owned())
    }
}

/// Parses Linux `ss -H -ltnp` / `ss -H -lunp` output to extract `(pid, process_name)`.
#[must_use]
pub fn parse_linux_ss_blocker(output: &str, port: u16) -> Option<PortBlocker> {
    let needle = format!(":{port}");
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let local_addr = cols[3];
        if !local_addr.ends_with(&needle) {
            continue;
        }
        let pid_marker = line.find("pid=")?;
        let after_pid = &line[pid_marker + 4..];
        let pid_digits: String = after_pid.chars().take_while(char::is_ascii_digit).collect();
        let pid: u32 = pid_digits.parse().ok()?;
        let process_name = line.find("users:((\"").and_then(|start| {
            let rest = &line[start + 9..];
            let (name, _) = rest.split_once('"')?;
            (!name.is_empty()).then(|| name.to_owned())
        });
        return Some(PortBlocker { pid, process_name });
    }
    None
}
