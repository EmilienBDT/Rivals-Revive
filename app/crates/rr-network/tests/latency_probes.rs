//! Integration tests for non-blocking latency probes, the `60s` host monitor
//! with on-demand manual refresh, and bounded parallel batch pinging over `iroh`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rr_api_types::{IrohEndpointInfo, SERVER_PING_INTERVAL_SECS};
use rr_network::bridge::{
    HostConnectionDemux, HostDemuxConfig, HostUpstreamTargets, PeerMeshRouter,
};
use rr_network::latency::{
    BatchPingConfig, DEFAULT_PING_INTERVAL, HostPingConfig, HostPingMonitor, PingSample,
    PingStatus, measure_batch_parallel, probe_connection_rtt, probe_endpoint_addr,
    probe_endpoint_info,
};
use rr_network::{IrohNode, IrohNodeConfig, RouteKind, generate_secret_key};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn dummy_targets() -> HostUpstreamTargets {
    let dummy = SocketAddr::from(([127, 0, 0, 1], 9));
    HostUpstreamTargets {
        redirector_tcp: dummy,
        blaze_tcp: dummy,
        qos_http_tcp: dummy,
        qos_udp_primary: dummy,
        qos_udp_secondary: dummy,
        gameplay_udp: None,
    }
}

#[tokio::test]
async fn iroh_control_ping_measures_real_rtt_over_host_demux() -> TestResult {
    let host_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let host_addr = host_node.endpoint_addr();
    let mesh = Arc::new(PeerMeshRouter::new());
    let mesh_accept = Arc::clone(&mesh);

    let accept_task = tokio::spawn(async move {
        let conn = host_node.accept().await?;
        let demux = HostConnectionDemux::spawn_for_peer(
            1,
            conn,
            HostDemuxConfig::new(dummy_targets()),
            mesh_accept,
        )
        .await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((host_node, demux))
    });

    let sample_via_addr =
        probe_endpoint_addr(&client_node, host_addr.clone(), Duration::from_secs(2)).await;
    let (host_node, host_demux) = accept_task.await??;

    let rtt = sample_via_addr.status.rtt_ms().unwrap();
    assert!(sample_via_addr.status.is_reachable());
    assert!(rtt < 500, "loopback RTT too high: {rtt}ms");
    assert_eq!(sample_via_addr.route, RouteKind::DirectP2p);
    assert!(sample_via_addr.measured_at_unix_ms > 0);

    // Also verify probing over an already-established connection.
    let mesh_accept_2 = Arc::clone(&mesh);
    let accept_task_2 = tokio::spawn(async move {
        let conn = host_node.accept().await?;
        let demux2 = HostConnectionDemux::spawn_for_peer(
            2,
            conn,
            HostDemuxConfig::new(dummy_targets()),
            mesh_accept_2,
        )
        .await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((host_node, demux2))
    });
    let client_conn = client_node.connect_addr(host_addr).await?;
    let (host_node, host_demux_2) = accept_task_2.await??;

    let sample_via_conn = probe_connection_rtt(&client_conn, Duration::from_secs(2)).await;
    assert!(sample_via_conn.status.is_reachable());
    assert!(sample_via_conn.status.rtt_ms().unwrap() < 500);
    assert_eq!(sample_via_conn.route, RouteKind::DirectP2p);

    client_conn.close(0u32.into(), b"done");
    host_demux_2.shutdown().await;
    host_demux.shutdown().await;
    client_node.close().await;
    host_node.close().await;
    Ok(())
}

#[tokio::test]
async fn host_ping_monitor_enforces_60s_default_and_clean_cadence() -> TestResult {
    assert_eq!(DEFAULT_PING_INTERVAL, Duration::from_secs(60));
    assert_eq!(
        HostPingConfig::default().interval,
        Duration::from_secs(SERVER_PING_INTERVAL_SECS)
    );

    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    let monitor = HostPingMonitor::start_with_probe(
        HostPingConfig {
            interval: Duration::from_millis(60),
            timeout: Duration::from_millis(200),
        },
        move |_timeout| {
            let n = counter_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                PingSample {
                    status: PingStatus::Reachable {
                        rtt_ms: u64::try_from(n).unwrap_or(0) + 10,
                    },
                    route: RouteKind::DirectP2p,
                    measured_at_unix_ms: 1_000,
                }
            }
        },
    );
    assert_eq!(monitor.interval(), Duration::from_millis(60));

    let mut rx = monitor.subscribe();
    let started = Instant::now();
    // Immediate tick at t=0.
    tokio::time::timeout(Duration::from_secs(1), rx.changed()).await??;
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    // Wait for two more ticks (~120ms total).
    tokio::time::timeout(Duration::from_secs(1), rx.changed()).await??;
    tokio::time::timeout(Duration::from_secs(1), rx.changed()).await??;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "ticks fired too fast: {elapsed:?}"
    );
    assert!(counter.load(Ordering::SeqCst) >= 3);
    assert!(monitor.latest().unwrap().status.is_reachable());

    monitor.shutdown().await;
    let frozen = counter.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(counter.load(Ordering::SeqCst), frozen);
    Ok(())
}

#[tokio::test]
async fn host_ping_monitor_supports_manual_refresh_and_resets_timer() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    let monitor = HostPingMonitor::start_with_probe(HostPingConfig::default(), move |_timeout| {
        let n = counter_clone.fetch_add(1, Ordering::SeqCst);
        async move {
            PingSample {
                status: PingStatus::Reachable {
                    rtt_ms: u64::try_from(n).unwrap_or(0) + 20,
                },
                route: RouteKind::DirectP2p,
                measured_at_unix_ms: 2_000 + u64::try_from(n).unwrap_or(0),
            }
        }
    });
    assert_eq!(monitor.interval(), Duration::from_secs(60));

    let mut rx = monitor.subscribe();
    // Initial immediate tick at t=0.
    tokio::time::timeout(Duration::from_secs(1), rx.changed()).await??;
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(monitor.latest().unwrap().status.rtt_ms(), Some(20));

    // Manual refresh must fire immediately without waiting for the 60s interval.
    let started = Instant::now();
    monitor.trigger_refresh();
    tokio::time::timeout(Duration::from_millis(500), rx.changed()).await??;
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(monitor.latest().unwrap().status.rtt_ms(), Some(21));

    monitor.shutdown().await;
    let frozen = counter.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(counter.load(Ordering::SeqCst), frozen);
    Ok(())
}

#[tokio::test]
async fn batch_parallel_ping_preserves_order_bounds_concurrency_and_isolates_timeouts() {
    struct ActiveGuard(Arc<AtomicUsize>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    let targets = vec![
        ("srv-fast-0".to_owned(), 0u8),
        ("srv-slow-1".to_owned(), 1u8),
        ("srv-err-2".to_owned(), 2u8),
        ("srv-fast-3".to_owned(), 3u8),
        ("srv-slow-4".to_owned(), 4u8),
        ("srv-fast-5".to_owned(), 5u8),
    ];

    let active_clone = Arc::clone(&active);
    let peak_clone = Arc::clone(&peak);
    let results = measure_batch_parallel(
        targets,
        BatchPingConfig {
            timeout: Duration::from_millis(80),
            max_concurrency: 2,
        },
        move |kind, _timeout| {
            let active = Arc::clone(&active_clone);
            let peak = Arc::clone(&peak_clone);
            async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                let _guard = ActiveGuard(active);
                peak.fetch_max(now, Ordering::SeqCst);
                match kind {
                    1 | 4 => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        PingSample {
                            status: PingStatus::Reachable { rtt_ms: 250 },
                            route: RouteKind::RelayDerp,
                            measured_at_unix_ms: 2,
                        }
                    }
                    2 => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        PingSample {
                            status: PingStatus::Unreachable("refused".to_owned()),
                            route: RouteKind::Unknown,
                            measured_at_unix_ms: 3,
                        }
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        PingSample {
                            status: PingStatus::Reachable { rtt_ms: 15 },
                            route: RouteKind::DirectP2p,
                            measured_at_unix_ms: 1,
                        }
                    }
                }
            }
        },
    )
    .await;

    assert!(
        peak.load(Ordering::SeqCst) <= 2,
        "max_concurrency violated: peak={}",
        peak.load(Ordering::SeqCst)
    );
    let ids: Vec<&str> = results.iter().map(|r| r.server_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "srv-fast-0",
            "srv-slow-1",
            "srv-err-2",
            "srv-fast-3",
            "srv-slow-4",
            "srv-fast-5",
        ]
    );
    assert_eq!(results[0].status, PingStatus::Reachable { rtt_ms: 15 });
    assert_eq!(results[1].status, PingStatus::Timeout);
    assert_eq!(
        results[2].status,
        PingStatus::Unreachable("refused".to_owned())
    );
    assert_eq!(results[3].status, PingStatus::Reachable { rtt_ms: 15 });
    assert_eq!(results[4].status, PingStatus::Timeout);
    assert_eq!(results[5].status, PingStatus::Reachable { rtt_ms: 15 });
}

#[tokio::test]
async fn probe_unreachable_endpoint_handles_timeout_cleanly() -> TestResult {
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let ghost_secret = generate_secret_key()?;
    let ghost_id = ghost_secret.public();

    let bad_info = IrohEndpointInfo {
        endpoint_id: "not-a-valid-hex-id".to_owned(),
        relay_url: None,
        relay_only: false,
        alpn: rr_api_types::IROH_ALPN_STR.to_owned(),
    };
    let invalid_sample =
        probe_endpoint_info(&client_node, &bad_info, Duration::from_millis(100)).await;
    assert!(matches!(invalid_sample.status, PingStatus::Unreachable(_)));
    assert_eq!(invalid_sample.route, RouteKind::Unknown);

    let ghost_addr = iroh::EndpointAddr::new(ghost_id);
    let started = Instant::now();
    let sample = probe_endpoint_addr(&client_node, ghost_addr, Duration::from_millis(150)).await;
    assert!(!sample.status.is_reachable());
    assert!(started.elapsed() < Duration::from_secs(2));

    client_node.close().await;
    Ok(())
}
