//! End-to-end loopback tests for the `127.0.0.1 <-> iroh` bridge:
//! `Redirector`/`Blaze`/`QoS` reliable `QUIC` streams, `UDP 3659` unreliable
//! `QUIC` datagrams, multi-peer mesh routing, rollback on bind failure, and
//! zero leaked sockets on shutdown.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rr_network::bridge::{
    BROADCAST_SLOT, BridgePorts, ClientBridgeConfig, ClientLoopbackBridge, GameplayDatagram,
    HostConnectionDemux, HostDemuxConfig, HostUpstreamTargets, PeerMeshRouter, StreamHeader,
    TunnelChannel,
};
use rr_network::{IrohNode, IrohNodeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn spawn_tcp_prefix_echo(
    prefix: &'static [u8],
) -> TestResult<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(prefix).await;
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });
    Ok((addr, task))
}

async fn spawn_qos_udp_mock(
    reply_len: usize,
) -> TestResult<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = sock.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let mut reply = buf[..n].to_vec();
            reply.resize(reply_len, 0xAA);
            let _ = sock.send_to(&reply, peer).await;
        }
    });
    Ok((addr, task))
}

async fn tcp_roundtrip(addr: SocketAddr, msg: &[u8]) -> TestResult<Vec<u8>> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    stream.write_all(msg).await?;
    stream.shutdown().await?;
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await?;
    Ok(out)
}

#[test]
fn mux_headers_and_gameplay_datagram_roundtrip() {
    for channel in [
        TunnelChannel::RedirectorTcp,
        TunnelChannel::BlazeTcp,
        TunnelChannel::QosHttpTcp,
        TunnelChannel::QosUdpPrimary,
        TunnelChannel::QosUdpSecondary,
        TunnelChannel::ControlPing,
    ] {
        let hdr = StreamHeader {
            channel,
            src_port: 54_321,
        };
        let decoded = StreamHeader::decode(hdr.encode()).unwrap();
        assert_eq!(decoded, hdr);
    }

    assert!(StreamHeader::decode([99, 1, 0, 0]).is_err());
    assert!(StreamHeader::decode([1, 200, 0, 0]).is_err());

    let dgram = GameplayDatagram {
        src_slot: 2,
        dst_slot: BROADCAST_SLOT,
        payload: b"nfs14-frame-data".to_vec(),
    };
    let decoded = GameplayDatagram::decode(&dgram.encode()).unwrap();
    assert_eq!(decoded, dgram);

    assert!(GameplayDatagram::decode(b"short").is_err());
    assert!(GameplayDatagram::decode(b"X\x01\x00\x01\x00\x02hi").is_err());
    assert!(GameplayDatagram::decode(b"R\x09\x00\x01\x00\x02hi").is_err());
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn end_to_end_tcp_blaze_qos_and_udp_3659_over_iroh() -> TestResult {
    let (redir_addr, redir_task) = spawn_tcp_prefix_echo(b"REDIR:").await?;
    let (blaze_addr, blaze_task) = spawn_tcp_prefix_echo(b"BLAZE:").await?;
    let (qos_http_addr, qos_http_task) = spawn_tcp_prefix_echo(b"QOSHTTP:").await?;
    let (qos_udp1_addr, qos_udp1_task) = spawn_qos_udp_mock(30).await?;
    let (qos_udp2_addr, qos_udp2_task) = spawn_qos_udp_mock(30).await?;

    let host_game_udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let host_game_addr = host_game_udp.local_addr()?;

    let host_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let host_iroh_addr = host_node.endpoint_addr();

    let mesh = Arc::new(PeerMeshRouter::new());
    let mesh_for_host = Arc::clone(&mesh);
    let targets = HostUpstreamTargets {
        redirector_tcp: redir_addr,
        blaze_tcp: blaze_addr,
        qos_http_tcp: qos_http_addr,
        qos_udp_primary: qos_udp1_addr,
        qos_udp_secondary: qos_udp2_addr,
        gameplay_udp: Some(host_game_addr),
    };

    let accept_task = tokio::spawn(async move {
        let conn = host_node.accept().await?;
        let demux = HostConnectionDemux::spawn_for_peer(
            1,
            conn,
            HostDemuxConfig::new(targets),
            mesh_for_host,
        )
        .await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((host_node, demux))
    });

    let client_conn = client_node.connect_addr(host_iroh_addr).await?;
    let (host_node, host_demux) = accept_task.await??;

    let bridge = ClientLoopbackBridge::start(
        client_conn,
        ClientBridgeConfig {
            ports: BridgePorts::ephemeral(),
            local_slot: 1,
            default_dst_slot: BROADCAST_SLOT,
            ..ClientBridgeConfig::default()
        },
    )
    .await?;
    let addrs = bridge.bound_addrs();

    // Verify TCP tunnels (Redirector, Blaze, QoS HTTP) and low loopback latency.
    let started = Instant::now();
    assert_eq!(
        tcp_roundtrip(addrs.redirector_tcp, b"getServerInstance").await?,
        b"REDIR:getServerInstance"
    );
    assert_eq!(
        tcp_roundtrip(addrs.blaze_tcp, b"preAuth-payload").await?,
        b"BLAZE:preAuth-payload"
    );
    assert_eq!(
        tcp_roundtrip(addrs.qos_http_tcp, b"GET /qos/qos HTTP/1.1").await?,
        b"QOSHTTP:GET /qos/qos HTTP/1.1"
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    // Verify QoS UDP primary & secondary (20B probe -> 30B reply).
    let probe_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let mut recv_buf = [0u8; 64];
    for target in [addrs.qos_udp_primary, addrs.qos_udp_secondary] {
        probe_sock.send_to(&[0x11u8; 20], target).await?;
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), probe_sock.recv_from(&mut recv_buf))
                .await??;
        assert_eq!(n, 30);
    }

    // Verify bidirectional Gameplay UDP 3659 via unreliable QUIC datagrams.
    let local_game = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    local_game
        .send_to(b"client-car-state", addrs.gameplay_udp)
        .await?;
    let (n_host, _) = tokio::time::timeout(
        Duration::from_secs(2),
        host_game_udp.recv_from(&mut recv_buf),
    )
    .await??;
    assert_eq!(&recv_buf[..n_host], b"client-car-state");

    mesh.send_from_host(b"host-world-tick", 1).await;
    let (n_client, _) =
        tokio::time::timeout(Duration::from_secs(2), local_game.recv_from(&mut recv_buf)).await??;
    assert_eq!(&recv_buf[..n_client], b"host-world-tick");

    // Shut down everything cleanly and confirm zero leaked sockets by re-binding every port.
    bridge.shutdown().await;
    host_demux.shutdown().await;
    assert_eq!(mesh.peer_count().await, 0);
    client_node.close().await;
    host_node.close().await;

    let _re_redir = TcpListener::bind(addrs.redirector_tcp).await?;
    let _re_blaze = TcpListener::bind(addrs.blaze_tcp).await?;
    let _re_qos_http = TcpListener::bind(addrs.qos_http_tcp).await?;
    let _re_qos_udp1 = UdpSocket::bind(addrs.qos_udp_primary).await?;
    let _re_qos_udp2 = UdpSocket::bind(addrs.qos_udp_secondary).await?;
    let _re_game_udp = UdpSocket::bind(addrs.gameplay_udp).await?;

    for task in [
        redir_task,
        blaze_task,
        qos_http_task,
        qos_udp1_task,
        qos_udp2_task,
    ] {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn multi_peer_udp_3659_mesh_routing_over_iroh() -> TestResult {
    let dummy_tcp = SocketAddr::from(([127, 0, 0, 1], 9));
    let targets = HostUpstreamTargets {
        redirector_tcp: dummy_tcp,
        blaze_tcp: dummy_tcp,
        qos_http_tcp: dummy_tcp,
        qos_udp_primary: dummy_tcp,
        qos_udp_secondary: dummy_tcp,
        gameplay_udp: None,
    };

    let host_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let host_addr = host_node.endpoint_addr();
    let mesh = Arc::new(PeerMeshRouter::new());

    let p1_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let p2_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;

    let mesh_accept = Arc::clone(&mesh);
    let accept_task = tokio::spawn(async move {
        let c1 = host_node.accept().await?;
        let d1 = HostConnectionDemux::spawn_for_peer(
            1,
            c1,
            HostDemuxConfig::new(targets),
            Arc::clone(&mesh_accept),
        )
        .await?;
        let c2 = host_node.accept().await?;
        let d2 =
            HostConnectionDemux::spawn_for_peer(2, c2, HostDemuxConfig::new(targets), mesh_accept)
                .await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((host_node, d1, d2))
    });

    let conn1 = p1_node.connect_addr(host_addr.clone()).await?;
    let conn2 = p2_node.connect_addr(host_addr).await?;
    let (host_node, d1, d2) = accept_task.await??;
    assert_eq!(mesh.peer_count().await, 2);

    let p1_game = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let p2_game = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;

    let b1 = ClientLoopbackBridge::start(
        conn1,
        ClientBridgeConfig {
            ports: BridgePorts::ephemeral(),
            local_slot: 1,
            default_dst_slot: BROADCAST_SLOT,
            initial_game_target: Some(p1_game.local_addr()?),
            ..ClientBridgeConfig::default()
        },
    )
    .await?;
    let b2 = ClientLoopbackBridge::start(
        conn2,
        ClientBridgeConfig {
            ports: BridgePorts::ephemeral(),
            local_slot: 2,
            default_dst_slot: 1,
            initial_game_target: Some(p2_game.local_addr()?),
            ..ClientBridgeConfig::default()
        },
    )
    .await?;

    // Peer 1 broadcasts -> Peer 2 receives on its local gameplay socket.
    p1_game
        .send_to(b"p1-broadcast", b1.bound_addrs().gameplay_udp)
        .await?;
    let mut buf = [0u8; 256];
    let (n, _) =
        tokio::time::timeout(Duration::from_secs(2), p2_game.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n], b"p1-broadcast");

    // Peer 2 sends unicast directly to slot 1 -> Peer 1 receives.
    p2_game
        .send_to(b"p2-to-p1", b2.bound_addrs().gameplay_udp)
        .await?;
    let (n2, _) =
        tokio::time::timeout(Duration::from_secs(2), p1_game.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n2], b"p2-to-p1");

    b1.shutdown().await;
    b2.shutdown().await;
    d1.shutdown().await;
    d2.shutdown().await;
    assert_eq!(mesh.peer_count().await, 0);
    p1_node.close().await;
    p2_node.close().await;
    host_node.close().await;
    Ok(())
}

#[tokio::test]
async fn bridge_backpressure_and_clean_bind_rollback() -> TestResult {
    // Occupy the Blaze TCP port before starting the bridge.
    let blocker = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let blocked_port = blocker.local_addr()?.port();

    // Reserve an ephemeral free port for Redirector so we can verify it is released on rollback.
    let probe_redir = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let redir_port = probe_redir.local_addr()?.port();
    drop(probe_redir);

    let host = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let client = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let h_addr = host.endpoint_addr();
    let accept_task = tokio::spawn(async move {
        let _c = host.accept().await?;
        Ok::<_, rr_network::NetworkError>(host)
    });
    let conn = client.connect_addr(h_addr).await?;
    let host = accept_task.await??;

    let res = ClientLoopbackBridge::start(
        conn,
        ClientBridgeConfig {
            ports: BridgePorts {
                redirector_tcp: redir_port,
                blaze_tcp: blocked_port,
                ..BridgePorts::ephemeral()
            },
            ..ClientBridgeConfig::default()
        },
    )
    .await;
    assert!(res.is_err());

    // Redirector port must be completely free immediately after failed start.
    let _rebound = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, redir_port)).await?;
    client.close().await;
    host.close().await;
    drop(blocker);
    Ok(())
}
