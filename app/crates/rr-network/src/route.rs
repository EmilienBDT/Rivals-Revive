//! Real-time `iroh` connection route classification (`DirectP2p` vs `RelayDerp`).

use iroh::TransportAddr;
use iroh::endpoint::Connection;

/// Transport path type currently carrying an `iroh` QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteKind {
    /// Direct peer-to-peer UDP path (LAN or NAT hole-punched).
    DirectP2p,
    /// Relayed encrypted path via a `DERP` relay server.
    RelayDerp,
    /// No active path is currently reported.
    Unknown,
}

/// Snapshot of the selected network path and observed round-trip latency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSnapshot {
    /// Active route classification.
    pub kind: RouteKind,
    /// Observed path RTT in milliseconds, when available.
    pub rtt_ms: Option<u64>,
    /// Display string describing the remote IP or relay URL, when available.
    pub remote_addr: Option<String>,
}

/// Inspects `conn.paths()` to report whether traffic flows directly over P2P UDP
/// or through a `DERP` relay, along with the current RTT in milliseconds.
#[must_use]
pub fn classify_connection_route(conn: &Connection) -> RouteSnapshot {
    let paths = conn.paths();
    let mut fallback = None;

    for info in paths.iter() {
        let kind = if info.is_ip() {
            RouteKind::DirectP2p
        } else if info.is_relay() {
            RouteKind::RelayDerp
        } else {
            RouteKind::Unknown
        };
        let remote_addr = match info.remote_addr() {
            TransportAddr::Ip(sock) => Some(sock.to_string()),
            TransportAddr::Relay(url) => Some(url.to_string()),
            _ => None,
        };
        let rtt_ms = u64::try_from(info.rtt().as_millis()).ok();
        let snap = RouteSnapshot {
            kind,
            rtt_ms,
            remote_addr,
        };
        if info.is_selected() {
            return snap;
        }
        if fallback.is_none() {
            fallback = Some(snap);
        }
    }

    fallback.unwrap_or(RouteSnapshot {
        kind: RouteKind::Unknown,
        rtt_ms: None,
        remote_addr: None,
    })
}
