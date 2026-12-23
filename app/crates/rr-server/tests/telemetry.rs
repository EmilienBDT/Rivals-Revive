//! Integration tests for real-time server telemetry: status badges, uptime clock,
//! `1-minute` latency self-ping with manual refresh, structured session/moderation
//! activity events, and the redacted bounded console ring buffer.

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rr_api_types::SERVER_PING_INTERVAL_SECS;
use rr_core::{LogBuffer, LogFilter, LogLevel};
use rr_network::{HostPingConfig, PingSample, PingStatus, RouteKind};
use rr_protocol::blaze::common::IpPairAddr;
use rr_protocol::blaze::{
    BlazeSessionState, CMD_AUTH_ORIGIN_LOGIN, COMP_AUTHENTICATION, DEFAULT_PLAYER_EMAIL,
};
use rr_protocol::fire2::Fire2Frame;
use rr_protocol::gamemanager::{
    CMD_ADVANCE_GAME_STATE, CMD_START_MATCHMAKING, COMP_GAME_MANAGER, GameState, NOTIFY_GAME_SETUP,
};
use rr_protocol::tdf::{
    TdfField, TdfListItem, TdfValue, TdfWireType, decode_tdf, encode_tdf, find_field, tdf_tag,
};
use rr_server::{
    ActivityEvent, GameServerConfig, GameServerHandle, LifecycleSnapshot, LobbyConfig,
    LobbyManager, ModerationEvent, PeerRouteMode, PlayerPeerMetadata, ServerStatusBadge,
    ServerTelemetry, StartupPhase, format_uptime,
};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> TestResult<PathBuf> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rivals-revive-telemetry-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_session(uid: i64, name: &str, octet: u8) -> BlazeSessionState {
    let mut s = BlazeSessionState::new(Ipv4Addr::new(192, 0, 2, octet));
    s.uid = Some(uid);
    s.persona = Some(name.to_owned());
    DEFAULT_PLAYER_EMAIL.clone_into(&mut s.email);
    s.addr = IpPairAddr::single(Ipv4Addr::new(192, 0, 2, octet), 3659);
    s
}

fn login_frame(seq: u16, token: &str) -> TestResult<Fire2Frame> {
    let payload = encode_tdf(&[TdfField::string(tdf_tag(b"AUTH"), token)])?;
    Ok(Fire2Frame::request(
        COMP_AUTHENTICATION,
        CMD_AUTH_ORIGIN_LOGIN,
        seq,
        payload,
    ))
}

fn mm_frame(seq: u16, name: &str, addr: IpPairAddr) -> TestResult<Fire2Frame> {
    let crit = vec![TdfField::list_struct(
        tdf_tag(b"RLST"),
        vec![vec![
            TdfField::string(tdf_tag(b"NAME"), "gameMembershipRule"),
            TdfField::new(
                tdf_tag(b"VALU"),
                TdfValue::List {
                    elem_type: TdfWireType::String,
                    items: vec![TdfListItem::Value(TdfValue::String("Public".to_owned()))],
                },
            ),
        ]],
    )];
    let payload = encode_tdf(&[
        TdfField::structure(tdf_tag(b"CRIT"), crit),
        TdfField::int(tdf_tag(b"DUR "), 6000),
        TdfField::string(tdf_tag(b"GNAM"), name),
        TdfField::int(tdf_tag(b"GSET"), 287),
        TdfField::string(tdf_tag(b"GVER"), "1.0.0"),
        TdfField::int(tdf_tag(b"MODE"), 3),
        TdfField::int(tdf_tag(b"NTOP"), 0),
        TdfField::int(tdf_tag(b"PMAX"), 6),
        addr.to_union_field(tdf_tag(b"PNET")),
        TdfField::int(tdf_tag(b"PRES"), 1),
        TdfField::int(tdf_tag(b"TID "), 65_535),
        TdfField::int(tdf_tag(b"VOIP"), 0),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_START_MATCHMAKING,
        seq,
        payload,
    ))
}

fn advance_in_game(seq: u16, gid: i64) -> TestResult<Fire2Frame> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), gid),
        TdfField::int(tdf_tag(b"GSTA"), GameState::InGame.as_i64()),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_ADVANCE_GAME_STATE,
        seq,
        payload,
    ))
}

fn extract_setup_gid(direct_notifications: &[Fire2Frame]) -> TestResult<i64> {
    let setup = direct_notifications
        .iter()
        .find(|f| f.component == COMP_GAME_MANAGER && f.command == NOTIFY_GAME_SETUP)
        .ok_or("missing NotifyGameSetup")?;
    let fields = decode_tdf(&setup.payload)?;
    let Some(TdfValue::Struct(game)) = find_field(&fields, tdf_tag(b"GAME")) else {
        return Err("missing GAME struct".into());
    };
    match find_field(game, tdf_tag(b"GID ")) {
        Some(TdfValue::Int(gid)) => Ok(*gid),
        _ => Err("missing GID".into()),
    }
}

#[test]
fn status_badge_transitions_uptime_and_formatting() {
    assert_eq!(format_uptime(0), "00:00:00");
    assert_eq!(format_uptime(65), "00:01:05");
    assert_eq!(format_uptime(3_661), "01:01:01");

    let ok_ping = PingSample {
        status: PingStatus::Reachable { rtt_ms: 14 },
        route: RouteKind::DirectP2p,
        measured_at_unix_ms: 1,
    };
    let bad_ping = PingSample {
        status: PingStatus::Timeout,
        route: RouteKind::Unknown,
        measured_at_unix_ms: 2,
    };

    assert_eq!(
        ServerStatusBadge::derive(StartupPhase::Stopped, None, false),
        ServerStatusBadge::Stopped
    );
    assert_eq!(
        ServerStatusBadge::derive(StartupPhase::StartingIroh, None, false),
        ServerStatusBadge::Starting
    );
    assert_eq!(
        ServerStatusBadge::derive(StartupPhase::Running, Some(&ok_ping), false),
        ServerStatusBadge::Running
    );
    assert_eq!(
        ServerStatusBadge::derive(StartupPhase::Running, Some(&bad_ping), false),
        ServerStatusBadge::Degraded
    );
    assert_eq!(
        ServerStatusBadge::derive(StartupPhase::Running, Some(&ok_ping), true),
        ServerStatusBadge::Degraded
    );
    assert_eq!(
        ServerStatusBadge::derive(StartupPhase::Error, None, false),
        ServerStatusBadge::Error
    );

    let (tx, rx) = watch::channel(LifecycleSnapshot::default());
    let telemetry = ServerTelemetry::new(rx, SERVER_PING_INTERVAL_SECS, None);
    let mgr = LobbyManager::new(LobbyConfig::default(), None);
    assert!(mgr.is_ok());
    assert_eq!(telemetry.ping_interval_secs(), 60);
    assert_eq!(telemetry.uptime_secs(), 0);

    let _ = tx.send(LifecycleSnapshot::new(StartupPhase::Running, None));
    telemetry.mark_running();
    telemetry.record_ping(ok_ping);
    telemetry.set_worker_degraded(false);
    if let Ok(lobby) = mgr {
        let snap = telemetry.snapshot(&lobby.snapshot());
        assert_eq!(snap.status, ServerStatusBadge::Running);
        assert_eq!(snap.ping_ms(), Some(14));
        telemetry.set_worker_degraded(true);
        assert_eq!(
            telemetry.snapshot(&lobby.snapshot()).status,
            ServerStatusBadge::Degraded
        );
    }
    telemetry.mark_stopped();
    assert_eq!(telemetry.uptime_secs(), 0);
}

#[test]
fn activity_events_cover_full_session_and_moderation_lifecycle() -> TestResult {
    let telemetry = Arc::new(ServerTelemetry::standalone());
    let mut rx = telemetry.subscribe_activity();
    let mut mgr = LobbyManager::new(LobbyConfig::default(), None)?;
    mgr.set_telemetry(Arc::clone(&telemetry));

    // Player 1 logs in and creates a public session.
    let mut s1 = make_session(100, "Alpha", 1);
    mgr.handle_blaze_frame(&mut s1, &login_frame(1, "t1")?, None, 1_000)?;
    let addr1 = s1.addr;
    let out1 = mgr.handle_blaze_frame(&mut s1, &mm_frame(2, "Alpha", addr1)?, None, 1_001)?;
    let gid = extract_setup_gid(&out1.direct_notifications)?;
    mgr.handle_blaze_frame(&mut s1, &advance_in_game(3, gid)?, None, 1_002)?;

    // Player 2 logs in and joins Player 1's session.
    let mut s2 = make_session(200, "Beta", 2);
    mgr.handle_blaze_frame(&mut s2, &login_frame(1, "t2")?, None, 1_003)?;
    let addr2 = s2.addr;
    mgr.handle_blaze_frame(&mut s2, &mm_frame(2, "Beta", addr2)?, None, 1_004)?;
    mgr.update_peer_metadata(
        100,
        PlayerPeerMetadata {
            ea_account_id: Some("EA-ALPHA".to_owned()),
            iroh_endpoint_id: None,
            route_mode: PeerRouteMode::DirectP2p,
            peer_slot: Some(1),
        },
    );

    // Kick Alpha (host) -> triggers host migration to Beta + PlayerLeftSession + PlayerKicked.
    mgr.kick_player(100, Some("Timeout".to_owned()), 1_005)?;
    // Disconnect Beta -> empties and removes session.
    mgr.disconnect_player(200, 1_006)?;

    let history = telemetry.activity_history();
    assert!(
        history
            .iter()
            .any(|e| matches!(e, ActivityEvent::PlayerJoinedServer { uid: 100, .. }))
    );
    assert!(history.iter().any(|e| matches!(
        e,
        ActivityEvent::SessionCreated { gid: g, host_uid: 100, .. } if *g == gid
    )));
    assert!(history.iter().any(|e| matches!(
        e,
        ActivityEvent::PlayerJoinedSession { uid: 200, session_gid: g, session_players: 2, .. } if *g == gid
    )));
    assert!(history.iter().any(|e| matches!(
        e,
        ActivityEvent::HostMigrated { gid: g, old_host_uid: 100, new_host_uid: 200, .. } if *g == gid
    )));
    assert!(history.iter().any(|e| matches!(
        e,
        ActivityEvent::Moderation(ModerationEvent::PlayerKicked { uid: 100, .. })
    )));
    assert!(history.iter().any(|e| matches!(
        e,
        ActivityEvent::SessionRemoved { gid: g, .. } if *g == gid
    )));
    assert!(history.iter().any(|e| matches!(
        e,
        ActivityEvent::PlayerLeftServer {
            uid: 200,
            online_players: 0,
            ..
        }
    )));
    assert!(rx.try_recv().is_ok(), "live broadcast must emit events");
    Ok(())
}

#[test]
fn console_ring_buffer_filters_redacts_secrets_and_clears_cleanly() {
    let buffer = LogBuffer::new(3);
    let (_tx, rx) = watch::channel(LifecycleSnapshot::default());
    let telemetry = ServerTelemetry::new(rx, 60, Some(buffer));

    telemetry.push_console_log(
        LogLevel::Info,
        "rr_server::auth",
        "password=SuperSecretValue",
    );
    telemetry.push_console_log(LogLevel::Warn, "rr_server::lobby", "Host migration started");
    telemetry.push_console_log(LogLevel::Error, "rr_server::worker", "Heartbeat failed");
    telemetry.push_console_log(LogLevel::Debug, "rr_server::net", "Oldest evicted");

    // Capacity is 3, so oldest INFO entry was evicted.
    assert_eq!(telemetry.console().len(), 3);
    let warns = telemetry.console_snapshot(&LogFilter {
        min_level: Some(LogLevel::Warn),
        ..LogFilter::default()
    });
    assert_eq!(warns.len(), 2);

    // Explicit secret redaction check on a fresh buffer.
    let redact_tel = ServerTelemetry::standalone();
    redact_tel.push_console_log(
        LogLevel::Info,
        "rr_server::auth",
        "Authorization: Bearer top-secret-token-xyz",
    );
    let entries = redact_tel.console_snapshot(&LogFilter::default());
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].message.contains("top-secret-token-xyz"));

    telemetry.clear_console();
    assert_eq!(telemetry.console_snapshot(&LogFilter::default()), []);
}

#[tokio::test]
async fn live_server_ping_monitor_enforces_60s_default_measures_real_rtt_and_supports_manual_refresh()
-> TestResult {
    let dir = unique_temp_dir("live-ping")?;
    let cfg = GameServerConfig {
        enable_self_ping: true,
        ping_config: HostPingConfig::default(),
        ..GameServerConfig::local_test(dir.clone())
    };
    assert_eq!(cfg.ping_config.interval, Duration::from_secs(60));

    let server = GameServerHandle::start(cfg).await?;
    assert_eq!(server.ping_interval(), Duration::from_secs(60));

    let mut ping_rx = server.telemetry().subscribe_ping();
    // Initial probe fires immediately on startup.
    let first = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(sample) = ping_rx.borrow().clone() {
                return sample;
            }
            if ping_rx.changed().await.is_err() {
                break;
            }
        }
        PingSample {
            status: PingStatus::Timeout,
            route: RouteKind::Unknown,
            measured_at_unix_ms: 0,
        }
    })
    .await?;
    assert!(
        first.status.is_reachable(),
        "expected reachable initial self-ping: {first:?}"
    );

    // Manual refresh triggers an immediate second sample well before the 60s tick.
    let prev_ts = first.measured_at_unix_ms;
    assert!(server.trigger_ping_refresh());
    let refreshed = tokio::time::timeout(Duration::from_secs(4), async {
        while ping_rx.changed().await.is_ok() {
            if let Some(sample) = ping_rx.borrow().clone()
                && sample.measured_at_unix_ms >= prev_ts
            {
                return sample;
            }
        }
        first.clone()
    })
    .await?;
    assert!(refreshed.status.is_reachable());

    let snap = server.telemetry_snapshot().await;
    assert_eq!(snap.status, ServerStatusBadge::Running);
    assert_eq!(snap.ping_interval_secs, 60);
    assert!(snap.ping_ms().is_some());

    let tel = server.telemetry();
    server.shutdown().await;
    let history = tel.activity_history();
    assert!(
        history
            .iter()
            .any(|e| matches!(e, ActivityEvent::ServerStarted { .. }))
    );
    assert!(
        history
            .iter()
            .any(|e| matches!(e, ActivityEvent::ServerStopped { .. }))
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
