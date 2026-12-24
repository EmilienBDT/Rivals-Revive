//! Integration tests for `rr-server` lifecycle orchestration, port conflict
//! detection, headless CLI parsing, live local protocol listeners, `iroh`
//! connectivity, and zero-leak shutdown.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rr_network::{IrohNode, IrohNodeConfig, probe_connection_rtt};
use rr_protocol::blaze::{CMD_REDIRECTOR_GET_SERVER_INSTANCE, COMP_REDIRECTOR};
use rr_protocol::fire2::Fire2Frame;
use rr_protocol::qos::{LATENCY_PROBE_LEN, LATENCY_REPLY_LEN};
use rr_protocol::tls::{VER_TLS11, connect_tls11_rc4_client};
use rr_server::{
    CliAction, GameServerConfig, GameServerHandle, HeadlessCliArgs, LifecycleSnapshot,
    PortProtocol, ServerError, ServerPorts, StartupPhase, parse_linux_ss_blocker,
    parse_windows_netstat_pid, parse_windows_tasklist_name,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> TestResult<PathBuf> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rivals-revive-server-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[tokio::test]
async fn server_starts_progresses_serves_protocols_and_shuts_down_without_leaks() -> TestResult {
    let dir = unique_temp_dir("lifecycle")?;
    let (progress_tx, mut progress_rx) = watch::channel(LifecycleSnapshot::default());
    let initial_phase = progress_rx.borrow().phase;
    assert_eq!(initial_phase, StartupPhase::Stopped);

    let observer = tokio::spawn(async move {
        let mut phases = vec![initial_phase];
        while progress_rx.changed().await.is_ok() {
            let phase = progress_rx.borrow().phase;
            if phases.last() != Some(&phase) {
                phases.push(phase);
            }
            if phase == StartupPhase::Stopped {
                break;
            }
        }
        phases
    });

    let server = GameServerHandle::start_with_progress(
        GameServerConfig::local_test(dir.clone()),
        progress_tx,
    )
    .await?;
    let addrs = server.bound_addrs();

    // 1. Live QoS HTTP /qos/qos endpoint.
    let mut qos_tcp = TcpStream::connect(addrs.qos_http_tcp).await?;
    qos_tcp
        .write_all(
            b"GET /qos/qos?vers=1&qtyp=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await?;
    let mut qos_resp = String::new();
    qos_tcp.read_to_string(&mut qos_resp).await?;
    assert!(qos_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(qos_resp.contains("<qos>"));

    // 2. Live QoS UDP latency probe (20B -> 30B).
    let probe_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    probe_sock
        .send_to(&[0x11u8; LATENCY_PROBE_LEN], addrs.qos_udp_primary)
        .await?;
    let mut udp_buf = [0u8; 64];
    let (len, _) =
        tokio::time::timeout(Duration::from_secs(2), probe_sock.recv_from(&mut udp_buf)).await??;
    assert_eq!(len, LATENCY_REPLY_LEN);

    // 3. Live Redirector TLS 1.1 RC4 getServerInstance (5/1).
    let redir_tcp = TcpStream::connect(addrs.redirector_tcp).await?;
    let (mut tls, _cert_der) = connect_tls11_rc4_client(redir_tcp, VER_TLS11).await?;
    let req = Fire2Frame::request(
        COMP_REDIRECTOR,
        CMD_REDIRECTOR_GET_SERVER_INSTANCE,
        1,
        Vec::new(),
    );
    tls.write_app_data(&req.encode()?).await?;
    let reply_bytes = tokio::time::timeout(Duration::from_secs(2), tls.read_app_data())
        .await??
        .ok_or("redirector closed before replying")?;
    let (reply, _) =
        Fire2Frame::try_decode_prefix(&reply_bytes)?.ok_or("incomplete redirector Fire2 reply")?;
    assert_eq!(reply.component, COMP_REDIRECTOR);
    assert_eq!(reply.command, CMD_REDIRECTOR_GET_SERVER_INSTANCE);
    assert_eq!(reply.seq, 1);

    // 4. Live iroh incoming connection + ControlPing RTT probe.
    let client_iroh = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let client_conn = client_iroh
        .connect_addr(server.iroh_node().endpoint_addr())
        .await?;
    let sample = probe_connection_rtt(&client_conn, Duration::from_secs(2)).await;
    assert!(
        sample.status.is_reachable(),
        "expected reachable iroh ping: {sample:?}"
    );
    client_conn.close(0u32.into(), b"done");
    client_iroh.close().await;

    // 5. Graceful shutdown releases all 5 exact ports immediately.
    // Note: `tokio::sync::watch` coalesces synchronous back-to-back startup phases
    // (`CheckingPorts` -> `PreparingCert` -> `StartingIroh`) when the observer task
    // isn't polled between them, so we assert the guaranteed observable transitions.
    server.shutdown().await;
    let phases = tokio::time::timeout(Duration::from_secs(2), observer).await??;
    assert_eq!(phases.first(), Some(&StartupPhase::Stopped));
    assert!(phases.contains(&StartupPhase::Running), "phases={phases:?}");
    assert!(
        phases.contains(&StartupPhase::Stopping),
        "phases={phases:?}"
    );
    assert_eq!(phases.last(), Some(&StartupPhase::Stopped));

    let _re_redir = TcpListener::bind(addrs.redirector_tcp).await?;
    let _re_blaze = TcpListener::bind(addrs.blaze_tcp).await?;
    let _re_qos_http = TcpListener::bind(addrs.qos_http_tcp).await?;
    let _re_qos_udp1 = UdpSocket::bind(addrs.qos_udp_primary).await?;
    let _re_qos_udp2 = UdpSocket::bind(addrs.qos_udp_secondary).await?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn server_detects_port_conflict_and_rolls_back_cleanly() -> TestResult {
    let dir = unique_temp_dir("conflict")?;
    let blocker = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let blocked_port = blocker.local_addr()?.port();

    let free_probe = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let free_port = free_probe.local_addr()?.port();
    drop(free_probe);

    let cfg = GameServerConfig {
        ports: ServerPorts {
            redirector_tcp: free_port,
            blaze_tcp: blocked_port,
            ..ServerPorts::ephemeral()
        },
        check_ports_before_bind: true,
        ..GameServerConfig::local_test(dir.clone())
    };

    let err = GameServerHandle::start(cfg)
        .await
        .err()
        .ok_or("expected port conflict error")?;
    assert!(err.is_user_fixable());
    assert!(matches!(
        err,
        ServerError::PortInUse {
            port,
            protocol: PortProtocol::Tcp,
            ..
        } if port == blocked_port
    ));

    // Free port must remain unbound after failed startup.
    let _rebound = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, free_port)).await?;
    drop(blocker);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn headless_cli_parses_relay_only_env_and_validates_inputs() -> TestResult {
    let dir = unique_temp_dir("cli")?;
    let token_file = dir.join("official.token");
    fs::write(&token_file, "super-secret-official-token-32-bytes-long\n")?;

    assert_eq!(
        HeadlessCliArgs::parse_from(["--help"], |_| None)?,
        CliAction::Help
    );
    assert_eq!(
        HeadlessCliArgs::parse_from(["--version"], |_| None)?,
        CliAction::Version
    );

    let env: BTreeMap<&str, &str> = BTreeMap::from([
        ("RR_SERVER_NAME", "Official EU"),
        ("RR_SERVER_ID", "off_eu_main"),
        ("RR_MAX_PLAYERS", "12"),
    ]);
    let CliAction::Run(parsed) = HeadlessCliArgs::parse_from(
        [
            "--headless",
            "--relay-only",
            "--worker-url",
            "https://api.example.com",
            "--official-token-file",
            token_file.to_str().ok_or("non-UTF8 temp path")?,
        ],
        |k| env.get(k).map(|v| (*v).to_owned()),
    )?
    else {
        return Err("expected CliAction::Run".into());
    };
    assert!(parsed.relay_only);
    assert_eq!(parsed.server_id, "off_eu_main");
    assert_eq!(parsed.max_players, 12);

    let cfg = parsed.into_server_config()?;
    assert!(cfg.iroh_config.relay_only);
    assert!(cfg.worker_sync.is_some());

    // Default max players is 0 (unlimited across sessions).
    let CliAction::Run(default_args) = HeadlessCliArgs::parse_from(["--headless"], |_| None)?
    else {
        return Err("expected CliAction::Run".into());
    };
    assert_eq!(default_args.max_players, 0);

    // Accepts the full u16 transport ceiling (65_535) and rejects overflow (65_536).
    let CliAction::Run(max_args) =
        HeadlessCliArgs::parse_from(["--max-players", "65535"], |_| None)?
    else {
        return Err("expected CliAction::Run".into());
    };
    assert_eq!(max_args.max_players, u16::MAX);
    assert!(HeadlessCliArgs::parse_from(["--max-players", "65536"], |_| None).is_err());
    assert!(HeadlessCliArgs::parse_from(["--id", "pub_wrong"], |_| None).is_err());

    // Rejects Worker registration without --relay-only.
    let CliAction::Run(insecure) =
        HeadlessCliArgs::parse_from(["--worker-url", "https://api.example.com"], |k| {
            (k == "RR_OFFICIAL_HOST_TOKEN").then(|| "tok-value-at-least-32-bytes-long!".to_owned())
        })?
    else {
        return Err("expected CliAction::Run".into());
    };
    assert!(insecure.into_server_config().is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn port_blocker_parsers_extract_pid_and_name() {
    let netstat = "\
  Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:42127        0.0.0.0:0              LISTENING       4321
  TCP    0.0.0.0:14219          0.0.0.0:0              LISTENING       9876
";
    assert_eq!(parse_windows_netstat_pid(netstat, 42_127), Some(4321));
    assert_eq!(parse_windows_netstat_pid(netstat, 14_219), Some(9876));
    assert_eq!(parse_windows_netstat_pid(netstat, 17_502), None);

    let tasklist = "\"OtherLauncher.exe\",\"4321\",\"Console\",\"1\",\"24,100 K\"\r\n";
    assert_eq!(
        parse_windows_tasklist_name(tasklist).as_deref(),
        Some("OtherLauncher.exe")
    );

    let ss_out = "LISTEN 0 128 127.0.0.1:42127 0.0.0.0:* users:((\"rr-server\",pid=2468,fd=7))\n";
    let blocker = parse_linux_ss_blocker(ss_out, 42_127).unwrap();
    assert_eq!(blocker.pid, 2468);
    assert_eq!(blocker.process_name.as_deref(), Some("rr-server"));
    assert_eq!(parse_linux_ss_blocker(ss_out, 9999), None);
}

#[tokio::test]
async fn blaze_acknowledges_unknown_requests_and_handles_transport_pings() -> TestResult {
    use rr_protocol::fire2::{Fire2Frame, Fire2MessageType};
    use rr_protocol::tls::connect_tls11_rc4_client;
    use tokio::net::TcpStream;

    let dir = unique_temp_dir("blaze_ack_ping")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(dir.clone())).await?;
    let blaze_addr = server.bound_addrs().blaze_tcp;

    let stream = TcpStream::connect(blaze_addr).await?;
    let (mut tls, _cert) = connect_tls11_rc4_client(stream, 0x0300).await?;

    // 1. PingReply must be silently ignored without error or reply.
    tls.write_app_data(&Fire2Frame::ping_reply(99).encode()?)
        .await?;

    // 2. Client Ping must receive matching PingReply.
    tls.write_app_data(&Fire2Frame::ping(7).encode()?).await?;
    let pong_raw = tokio::time::timeout(Duration::from_secs(5), tls.read_app_data())
        .await??
        .ok_or("unexpected EOF waiting for ping reply")?;
    let pong = Fire2Frame::decode_exact(&pong_raw)?;
    assert_eq!(pong.msg_type, Fire2MessageType::PingReply);
    assert_eq!(pong.seq, 7);

    // 3. Unhandled RPC request must receive an empty Reply matching (comp, cmd, seq).
    let unknown_req = Fire2Frame::request(9, 23, 42, Vec::new());
    tls.write_app_data(&unknown_req.encode()?).await?;
    let ack_raw = tokio::time::timeout(Duration::from_secs(5), tls.read_app_data())
        .await??
        .ok_or("unexpected EOF waiting for empty ack")?;
    let ack = Fire2Frame::decode_exact(&ack_raw)?;
    assert_eq!(ack.msg_type, Fire2MessageType::Reply);
    assert_eq!(ack.component, 9);
    assert_eq!(ack.command, 23);
    assert_eq!(ack.seq, 42);
    assert_eq!(ack.error, 0);
    assert_eq!(ack.payload, [] as [u8; 0]);

    drop(tls);
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
