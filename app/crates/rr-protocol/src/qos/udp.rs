//! `DirtySDK` `QoS` UDP probe responder (`30`-byte latency reply and bandwidth probe reply).

use std::io::ErrorKind;
use std::net::{SocketAddr, SocketAddrV4};

use tokio::net::UdpSocket;

use super::xml::QosConfig;
use crate::ProtocolError;

/// Minimum UDP probe length accepted by `DirtySDK` `QoS`.
pub const MIN_PROBE_LEN: usize = 16;
/// Exact length of a `DirtySDK` latency probe (`0x14`).
pub const LATENCY_PROBE_LEN: usize = 20;
/// Exact length of a `DirtySDK` latency probe reply (`0x1E`).
pub const LATENCY_REPLY_LEN: usize = 30;
/// Hardcoded `requestid` written into latency probe replies so `NFS14.exe` selects
/// the latency / external-address branch (`ntohl(+0x04) < 2`).
pub const LATENCY_REPLY_REQUEST_ID: u32 = 1;

/// Classification of a handled `QoS` UDP probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosProbeKind {
    /// `20`-byte latency probe answered with a `30`-byte reply carrying external IP/port.
    Latency,
    /// Bandwidth probe answered with incremented `received_count` and `upstream_bps`.
    Bandwidth {
        /// Incremented probe counter (`probe[0x0C..0x10] + 1`).
        received_count: u32,
    },
    /// Probe shorter than [`MIN_PROBE_LEN`], echoed verbatim.
    TooShort,
}

/// Builds the reply payload for a single incoming `DirtySDK` `QoS` UDP probe.
#[must_use]
pub fn build_qos_probe_reply(
    config: &QosConfig,
    data: &[u8],
    peer: SocketAddrV4,
) -> (Vec<u8>, QosProbeKind) {
    if data.len() < MIN_PROBE_LEN {
        return (data.to_vec(), QosProbeKind::TooShort);
    }

    if data.len() == LATENCY_PROBE_LEN {
        let mut reply = Vec::with_capacity(LATENCY_REPLY_LEN);
        reply.extend_from_slice(data);
        // Select the latency / external-address path (`ntohl(+0x04) < 2`).
        reply[4..8].copy_from_slice(&LATENCY_REPLY_REQUEST_ID.to_be_bytes());
        let external_ip = config.probe_external_ip_for_peer(*peer.ip());
        reply.extend_from_slice(&external_ip.octets());
        reply.extend_from_slice(&peer.port().to_be_bytes());
        // Tail length `0x00000000` (no optional tail appended after offset 0x1E).
        reply.extend_from_slice(&[0u8; 4]);
        return (reply, QosProbeKind::Latency);
    }

    let mut reply = data.to_vec();
    let sent = u32::from_be_bytes([reply[12], reply[13], reply[14], reply[15]]);
    let received_count = sent.saturating_add(1);
    reply[12..16].copy_from_slice(&received_count.to_be_bytes());
    if reply.len() >= 24 {
        reply[20..24].copy_from_slice(&config.upstream_bps.to_be_bytes());
    }
    (reply, QosProbeKind::Bandwidth { received_count })
}

fn to_ipv4_socket_addr(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        SocketAddr::V4(v4) => Some(v4),
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddrV4::new(ip, v6.port())),
    }
}

/// Receives and answers one `DirtySDK` `QoS` UDP probe on `socket`.
///
/// Silently skips transient Windows `ConnectionReset` (`ICMP` port unreachable) errors
/// caused by an earlier peer closing its probe socket.
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] on unrecoverable socket errors.
pub async fn reply_qos_udp_once(
    socket: &UdpSocket,
    config: &QosConfig,
) -> Result<(SocketAddrV4, QosProbeKind), ProtocolError> {
    let mut buf = [0u8; 4096];
    loop {
        let (len, peer_raw) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(err) if err.kind() == ErrorKind::ConnectionReset => continue,
            Err(err) => return Err(ProtocolError::Io(err)),
        };
        let Some(peer) = to_ipv4_socket_addr(peer_raw) else {
            continue;
        };
        let (reply, kind) = build_qos_probe_reply(config, &buf[..len], peer);
        socket.send_to(&reply, peer_raw).await?;
        return Ok((peer, kind));
    }
}
