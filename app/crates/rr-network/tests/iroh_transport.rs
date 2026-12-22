//! Integration tests for `rr-network` (`iroh` QUIC endpoint, encrypted identity,
//! streams, datagrams, `--relay-only` IP suppression, and retry diagnostics).

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iroh::{EndpointAddr, RelayUrl};
use rr_core::{AppPaths, HOME_ENV_VAR};
use rr_network::{
    IROH_KEY_FILENAME, IrohNode, IrohNodeConfig, IrohRelaySetting, RouteKind,
    classify_connection_route, generate_secret_key, load_or_generate_secret_key, parse_endpoint_id,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rivals_revive_net_{label}_{}_{id}",
        std::process::id()
    ))
}

#[test]
fn secret_key_persists_encrypted_across_reloads() {
    let dir = unique_temp_dir("identity");
    let paths = AppPaths::from_root(&dir);

    let first = load_or_generate_secret_key(&paths).unwrap();
    let second = load_or_generate_secret_key(&paths).unwrap();
    assert_eq!(first.public(), second.public());

    let parsed = parse_endpoint_id(&first.public().to_string()).unwrap();
    assert_eq!(parsed, first.public());

    // On-disk key must be sealed with `RRSEC1`, never stored in plaintext.
    let key_file = paths.data_dir().join(IROH_KEY_FILENAME);
    let raw = fs::read(&key_file).unwrap();
    assert!(raw.starts_with(b"RRSEC1"));
    assert_ne!(raw.as_slice(), first.to_bytes().as_slice());

    // Debug output on config must redact secret key.
    let cfg = IrohNodeConfig {
        secret_key: Some(first),
        ..IrohNodeConfig::default()
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"));

    let _ = HOME_ENV_VAR;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn two_iroh_endpoints_tls13_streams_datagrams_and_clean_close() -> TestResult {
    let host = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let client = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;

    let host_addr = host.endpoint_addr();
    let host_id = host.endpoint_id();
    let client_id = client.endpoint_id();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let conn = host.accept().await?;
        assert_eq!(conn.remote_id(), client_id);

        // Reliable bidirectional QUIC stream echo.
        let (mut send, mut recv) = conn.accept_bi().await?;
        let msg = recv.read_to_end(1024).await?;
        send.write_all(&msg).await?;
        send.finish()?;

        // Unreliable QUIC datagram echo.
        let dgram = IrohNode::recv_datagram(&conn).await?;
        IrohNode::send_datagram(&conn, &dgram)?;

        let route = classify_connection_route(&conn);
        let _ = done_rx.await;
        host.close().await;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(route)
    });

    let conn = client.connect_addr(host_addr).await?;
    assert_eq!(conn.remote_id(), host_id);

    // Reliable stream exchange.
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(b"blaze-control-frame").await?;
    send.finish()?;
    let echoed = recv.read_to_end(1024).await?;
    assert_eq!(echoed, b"blaze-control-frame");

    // Unreliable datagram exchange (mirrors DirtySDK UDP 3659 traffic).
    IrohNode::send_datagram(&conn, b"udp-3659-state-packet")?;
    let dgram_reply = IrohNode::recv_datagram(&conn).await?;
    assert_eq!(dgram_reply, b"udp-3659-state-packet");

    let client_route = classify_connection_route(&conn);
    assert_eq!(client_route.kind, RouteKind::DirectP2p);
    assert!(client_route.rtt_ms.is_some());

    let _ = done_tx.send(());
    client.close().await;
    let server_route = server_task.await??;
    assert_eq!(server_route.kind, RouteKind::DirectP2p);
    Ok(())
}

#[tokio::test]
async fn relay_only_mode_exposes_zero_direct_ip_addresses() -> TestResult {
    // Invalid combination: relay_only + disabled relay must fail fast.
    let invalid = IrohNodeConfig {
        relay_only: true,
        relay_setting: IrohRelaySetting::Disabled,
        ..IrohNodeConfig::default()
    };
    assert!(IrohNode::bind(invalid).await.is_err());

    let custom_relay: RelayUrl = "https://relay.example.invalid/".parse()?;
    let cfg = IrohNodeConfig {
        relay_only: true,
        relay_setting: IrohRelaySetting::Custom(custom_relay),
        ..IrohNodeConfig::default()
    };
    let node = IrohNode::bind(cfg).await?;
    assert!(node.is_relay_only());
    assert_eq!(node.direct_ip_addrs(), [] as [SocketAddr; 0]);

    let info = node.endpoint_info();
    assert!(info.relay_only);
    info.validate()?;

    node.close().await;
    Ok(())
}

#[tokio::test]
async fn connect_timeout_and_retry_diagnostics() -> TestResult {
    let mut cfg = IrohNodeConfig::local_loopback();
    cfg.connect_timeout = Duration::from_millis(120);
    cfg.max_reconnect_attempts = 2;
    cfg.reconnect_base_delay = Duration::from_millis(20);
    let client = IrohNode::bind(cfg).await?;

    let dead_key = generate_secret_key()?;
    let dead_addr = EndpointAddr::new(dead_key.public());
    let err = client
        .connect_with_retry(dead_addr)
        .await
        .err()
        .ok_or("expected connect failure")?;
    assert_ne!(err.user_diagnostic(), "");

    client.close().await;
    Ok(())
}
