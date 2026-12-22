//! `DirtySDK` `QoS` HTTP XML coordinator (`/qos/qos`, `/qos/firewall`, `/qos/firetype`).

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ProtocolError;
use crate::blaze::constants::DEFAULT_QOS_PORT;

/// Default number of UDP `QoS` listener ports opened starting at [`DEFAULT_QOS_PORT`].
pub const DEFAULT_QOS_INTERFACES: u16 = 2;
/// Default number of bandwidth probes requested (`>= 2` required by `qtyp == 2`).
pub const DEFAULT_QOS_NUM_PROBES: u32 = 10;
/// Default bandwidth probe packet size in bytes (`> 0` required by `NFS14.exe`).
pub const DEFAULT_QOS_PROBE_SIZE: u32 = 64;
/// Default `requestid` returned in `QoS` XML responses (`>= 2` for bandwidth path).
pub const DEFAULT_QOS_REQUEST_ID: u32 = 1234;
/// Default `reqsecret` returned in `QoS` XML responses.
pub const DEFAULT_QOS_REQ_SECRET: u32 = 1;
/// Default `firetype` value (must never equal `5`, the `DirtySDK` unknown sentinel).
pub const DEFAULT_QOS_FIRETYPE: u32 = 1;
/// Default advertised server-measured upload bandwidth in bit/s.
pub const DEFAULT_QOS_UPSTREAM_BPS: u32 = 100_000_000;
/// Maximum HTTP request header size accepted on the `QoS` HTTP listener.
pub const MAX_QOS_HTTP_HEAD_BYTES: usize = 8 * 1024;
/// Sentinel `firetype` value in `DirtySDK` that suppresses the completion callback.
const FIRETYPE_UNKNOWN_SENTINEL: u32 = 5;

/// Runtime configuration for the `DirtySDK` `QoS` HTTP and UDP coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QosConfig {
    /// Base `QoS` HTTP/UDP port (`17502` by default).
    pub port: u16,
    /// Number of consecutive UDP probe ports listening (`port..port + interfaces`).
    pub interfaces: u16,
    /// Number of probes advertised in `/qos/qos` (`>= 2`).
    pub num_probes: u32,
    /// Probe payload size in bytes advertised in `/qos/qos`.
    pub probe_size: u32,
    /// Request ID advertised in XML responses (`>= 2` so bandwidth path is reachable).
    pub request_id: u32,
    /// Request secret echoed in XML responses.
    pub req_secret: u32,
    /// `firetype` enum reported by `/qos/firetype` (never `5`).
    pub firetype: u32,
    /// Upload bandwidth estimate (bit/s) written into bandwidth probe replies.
    pub upstream_bps: u32,
    /// Server IPv4 advertised to loopback peers.
    pub local_ip: Ipv4Addr,
    /// Server IPv4 advertised to remote peers (and returned as loopback peer's external IP).
    pub public_ip: Ipv4Addr,
}

impl Default for QosConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_QOS_PORT,
            interfaces: DEFAULT_QOS_INTERFACES,
            num_probes: DEFAULT_QOS_NUM_PROBES,
            probe_size: DEFAULT_QOS_PROBE_SIZE,
            request_id: DEFAULT_QOS_REQUEST_ID,
            req_secret: DEFAULT_QOS_REQ_SECRET,
            firetype: DEFAULT_QOS_FIRETYPE,
            upstream_bps: DEFAULT_QOS_UPSTREAM_BPS,
            local_ip: Ipv4Addr::LOCALHOST,
            public_ip: Ipv4Addr::LOCALHOST,
        }
    }
}

impl QosConfig {
    /// Returns a `requestid` guaranteed to be `>= 2` for `DirtySDK` bandwidth probing.
    #[must_use]
    pub const fn effective_request_id(&self) -> u32 {
        if self.request_id < 2 {
            2
        } else {
            self.request_id
        }
    }

    /// Returns a `numprobes` count guaranteed to be `>= 2`.
    #[must_use]
    pub const fn effective_num_probes(&self) -> u32 {
        if self.num_probes < 2 {
            2
        } else {
            self.num_probes
        }
    }

    /// Returns a `probesize` guaranteed to be at least `24` bytes.
    #[must_use]
    pub const fn effective_probe_size(&self) -> u32 {
        if self.probe_size < 24 {
            24
        } else {
            self.probe_size
        }
    }

    /// Returns a valid `firetype` value, replacing the `5` sentinel with [`DEFAULT_QOS_FIRETYPE`].
    #[must_use]
    pub const fn effective_firetype(&self) -> u32 {
        if self.firetype == FIRETYPE_UNKNOWN_SENTINEL {
            DEFAULT_QOS_FIRETYPE
        } else {
            self.firetype
        }
    }

    /// Chooses the server IPv4 address advertised to `peer_ip` in `/qos/firewall`.
    #[must_use]
    pub const fn server_ip_for_peer(&self, peer_ip: Ipv4Addr) -> Ipv4Addr {
        if peer_ip.is_loopback() {
            self.local_ip
        } else {
            self.public_ip
        }
    }

    /// Chooses the external IPv4 echoed back to `peer_ip` in UDP latency probe replies.
    #[must_use]
    pub const fn probe_external_ip_for_peer(&self, peer_ip: Ipv4Addr) -> Ipv4Addr {
        if peer_ip.is_loopback() {
            self.public_ip
        } else {
            peer_ip
        }
    }
}

/// Parsed `DirtySDK` `QoS` HTTP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosEndpoint {
    /// `/qos/qos` latency or bandwidth configuration request.
    Qos {
        /// Optional `qtyp` query parameter (`1` = latency, `2` = bandwidth).
        qtyp: Option<u32>,
    },
    /// `/qos/firewall` multi-interface endpoint list request.
    Firewall {
        /// Requested interface count (`nint`).
        nint: u16,
    },
    /// `/qos/firetype` NAT/firewall classification request.
    Firetype,
}

/// Extracts the request target from the first line of an `HTTP/1.x` request.
#[must_use]
pub fn parse_http_request_target(raw_request: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(raw_request).ok()?;
    let first_line = text.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let _method = parts.next()?;
    parts.next()
}

fn find_query_u32(query: &str, key: &str) -> Option<u32> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return v.parse::<u32>().ok();
        }
    }
    None
}

/// Classifies a `QoS` HTTP request target into a [`QosEndpoint`].
#[must_use]
pub fn parse_qos_endpoint(target: &str) -> QosEndpoint {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path.contains("/qos/firewall") {
        let nint = find_query_u32(query, "nint")
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(1)
            .max(1);
        QosEndpoint::Firewall { nint }
    } else if path.contains("/qos/firetype") {
        QosEndpoint::Firetype
    } else {
        let qtyp = find_query_u32(query, "qtyp");
        QosEndpoint::Qos { qtyp }
    }
}

/// Builds the `DirtySDK`-compatible XML body for a `QoS` HTTP request.
///
/// For `/qos/firewall`, `<ips>` and `<ports>` MUST be nested
/// (`<ips><ips>...</ips></ips>`) because `NFS14.exe` queries `".ips.ips"` and
/// `".ports.ports"` via `XmlFind`.
#[must_use]
pub fn build_qos_xml_body(config: &QosConfig, target: &str, peer_ip: Ipv4Addr) -> Vec<u8> {
    let request_id = config.effective_request_id();
    let req_secret = config.req_secret;
    let xml = match parse_qos_endpoint(target) {
        QosEndpoint::Firewall { nint } => {
            let max_interfaces = config.interfaces.max(1);
            let count = nint.clamp(1, max_interfaces);
            let server_ip = u32::from(config.server_ip_for_peer(peer_ip));
            let mut ips = String::new();
            let mut ports = String::new();
            for offset in 0..count {
                let _ = write!(ips, "<ips>{server_ip}</ips>");
                let port = config.port.saturating_add(offset);
                let _ = write!(ports, "<ports>{port}</ports>");
            }
            format!(
                "<firewall><numinterfaces>{count}</numinterfaces>\
                 <ips>{ips}</ips><ports>{ports}</ports>\
                 <requestid>{request_id}</requestid>\
                 <reqsecret>{req_secret}</reqsecret></firewall>"
            )
        }
        QosEndpoint::Firetype => {
            let firetype = config.effective_firetype();
            format!("<firetype><firetype>{firetype}</firetype></firetype>")
        }
        QosEndpoint::Qos { .. } => {
            let num_probes = config.effective_num_probes();
            let probe_size = config.effective_probe_size();
            let port = config.port;
            format!(
                "<qos><numprobes>{num_probes}</numprobes>\
                 <probesize>{probe_size}</probesize>\
                 <qosport>{port}</qosport>\
                 <requestid>{request_id}</requestid>\
                 <reqsecret>{req_secret}</reqsecret></qos>"
            )
        }
    };
    xml.into_bytes()
}

/// Formats a complete `HTTP/1.1 200 OK` XML response for a raw `QoS` HTTP request.
#[must_use]
pub fn build_qos_http_response(
    config: &QosConfig,
    raw_request: &[u8],
    peer_ip: Ipv4Addr,
) -> Vec<u8> {
    let target = parse_http_request_target(raw_request).unwrap_or("/qos/qos");
    let body = build_qos_xml_body(config, target, peer_ip);
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut response = Vec::with_capacity(header.len() + body.len());
    response.extend_from_slice(header.as_bytes());
    response.extend_from_slice(&body);
    response
}

/// Reads one HTTP request header from `stream` (capped at [`MAX_QOS_HTTP_HEAD_BYTES`])
/// and responds with the corresponding `DirtySDK` `QoS` XML document.
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] on read/write failure or
/// [`ProtocolError::InvalidHandshakeMessage`] if the header exceeds the limit.
pub async fn serve_qos_http_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &QosConfig,
    peer_ip: Ipv4Addr,
) -> Result<(), ProtocolError> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
        if buf.len() > MAX_QOS_HTTP_HEAD_BYTES {
            let reply =
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(reply).await?;
            stream.flush().await?;
            return Ok(());
        }
    }
    let response = build_qos_http_response(config, &buf, peer_ip);
    stream.write_all(&response).await?;
    stream.flush().await?;
    Ok(())
}
