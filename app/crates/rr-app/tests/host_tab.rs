//! Pure state-machine and live-runtime integration tests for the `rr-app` Host tab.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_api_types::ServerVisibility;
use rr_app::host::{
    COPY_FEEDBACK_SECS, ConsoleLevelFilter, DEFAULT_PRIVATE_SERVER_NAME,
    DEFAULT_PUBLIC_SERVER_NAME, HostEffect, HostMessage, HostRuntime, HostRuntimeSnapshot,
    HostState, PendingBanTarget, REFRESH_COOLDOWN_SECS, STOPPED_NOTICE_SECS,
};
use rr_app::tray::TrayStatus;
use rr_core::{AppConfig, LogEntry, LogLevel};
use rr_server::{
    GameServerConfig, GameServerHandle, ServerStatusBadge, ServerTelemetrySnapshot, StartupPhase,
};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-host-tab-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn running_snapshot(max_players: u16) -> HostRuntimeSnapshot {
    HostRuntimeSnapshot {
        telemetry: ServerTelemetrySnapshot {
            status: ServerStatusBadge::Running,
            phase: StartupPhase::Running,
            status_detail: None,
            error: None,
            user_fixable_error: false,
            uptime_secs: 5,
            latest_ping: None,
            ping_interval_secs: 60,
            online_players: 0,
            server_max_players: max_players,
            active_sessions: 0,
            sessions: Vec::new(),
        },
        activity: Vec::new(),
        bans: Vec::new(),
        console_entries: Vec::new(),
        players: Vec::new(),
    }
}

#[test]
fn visibility_switch_preserves_custom_server_name_and_updates_default() {
    let cfg = AppConfig::default();
    let mut state = HostState::from_config(&cfg);
    assert_eq!(state.visibility, ServerVisibility::Private);
    assert_eq!(state.server_name, DEFAULT_PRIVATE_SERVER_NAME);

    // Untouched default swaps cleanly when switching visibility.
    let _ = state.apply(HostMessage::SetVisibility(ServerVisibility::Public), "");
    assert_eq!(state.visibility, ServerVisibility::Public);
    assert_eq!(state.server_name, DEFAULT_PUBLIC_SERVER_NAME);

    // Custom typed name is preserved across switches.
    let _ = state.apply(HostMessage::ServerNameChanged("My Night Run".to_owned()), "");
    let _ = state.apply(HostMessage::SetVisibility(ServerVisibility::Private), "");
    assert_eq!(state.server_name, "My Night Run");
    let _ = state.apply(HostMessage::SetVisibility(ServerVisibility::Public), "");
    assert_eq!(state.server_name, "My Night Run");
}

#[test]
fn max_players_accepts_digits_only_and_defaults_to_unlimited() {
    let mut state = HostState::from_config(&AppConfig::default());
    assert_eq!(state.max_players_input, "0");

    let _ = state.apply(HostMessage::MaxPlayersChanged("1a2b!3".to_owned()), "");
    assert_eq!(state.max_players_input, "123");

    let _ = state.apply(HostMessage::MaxPlayersChanged("abc".to_owned()), "");
    assert_eq!(state.max_players_input, "");
    let effects = state.apply(HostMessage::SetVisibility(ServerVisibility::Public), "");
    assert_eq!(effects, Vec::<HostEffect>::new());
    let start_effects = state.apply(HostMessage::StartClicked, "");
    assert!(start_effects.iter().any(|ef| matches!(
        ef,
        HostEffect::PersistHostConfig { max_players: 0, .. }
    )));
}

#[test]
fn validation_rejects_short_name_and_short_private_password() {
    let mut state = HostState::from_config(&AppConfig::default());
    let _ = state.apply(HostMessage::ServerNameChanged("ab".to_owned()), "");
    assert_eq!(
        state.apply(HostMessage::StartClicked, ""),
        Vec::<HostEffect>::new()
    );
    assert!(state.error.is_some());
    assert_eq!(state.phase, StartupPhase::Stopped);

    let _ = state.apply(HostMessage::ServerNameChanged("Friends Room".to_owned()), "");
    let _ = state.apply(HostMessage::PasswordChanged(String::new()), "");
    assert_eq!(
        state.apply(HostMessage::StartClicked, ""),
        Vec::<HostEffect>::new()
    );
    let empty_err = state.error.as_ref().map_or("", |e| e.summary.as_str());
    assert_eq!(empty_err, "Please enter a password to start the server.");
    assert!(!empty_err.to_ascii_lowercase().contains("private"));
    assert_eq!(state.phase, StartupPhase::Stopped);

    let _ = state.apply(HostMessage::PasswordChanged("12".to_owned()), "");
    assert_eq!(
        state.apply(HostMessage::StartClicked, ""),
        Vec::<HostEffect>::new()
    );
    assert!(state.error.is_some());
    assert_eq!(state.phase, StartupPhase::Stopped);

    // Valid password copies cleanly and sets checkmark timer.
    let _ = state.apply(HostMessage::PasswordChanged("good-pass".to_owned()), "");
    let copy_effects = state.apply(HostMessage::CopyPassword, "");
    assert_eq!(
        copy_effects,
        vec![HostEffect::CopyToClipboard("good-pass".to_owned())]
    );
    assert_eq!(state.copied_password_secs, COPY_FEEDBACK_SECS);
}

#[test]
fn start_progress_online_metrics_and_five_second_ping_cooldown() {
    let mut state = HostState::from_config(&AppConfig::default());
    let _ = state.apply(HostMessage::SetVisibility(ServerVisibility::Public), "");
    assert_eq!(state.startup_progress(), 0.0);

    // Refresh Ping does nothing while offline.
    assert_eq!(
        state.apply(HostMessage::RefreshPingClicked, ""),
        Vec::<HostEffect>::new()
    );

    let start_effects = state.apply(HostMessage::StartClicked, "https://example.com");
    assert_eq!(state.phase, StartupPhase::CheckingPorts);
    assert!(state.startup_progress() > 0.0);
    assert!(start_effects.iter().any(|ef| matches!(ef, HostEffect::StartServer(_))));

    let started = state.apply(HostMessage::ServerStarted(Ok(running_snapshot(0))), "");
    assert_eq!(
        started,
        vec![
            HostEffect::SetTrayStatus(TrayStatus::Hosting),
            HostEffect::AutoJoinHostedServer {
                server_name: "Rivals Revive Public".to_owned(),
            },
        ]
    );
    assert!(state.is_running());
    assert!((state.startup_progress() - 1.0).abs() < f32::EPSILON);

    // Refresh Ping triggers immediately then enforces a 5s cooldown.
    assert_eq!(
        state.apply(HostMessage::RefreshPingClicked, ""),
        vec![HostEffect::RefreshPing]
    );
    assert_eq!(state.ping_cooldown_secs, REFRESH_COOLDOWN_SECS);
    assert_eq!(
        state.apply(HostMessage::RefreshPingClicked, ""),
        Vec::<HostEffect>::new()
    );

    for _ in 0..REFRESH_COOLDOWN_SECS {
        let _ = state.tick_1s();
    }
    assert_eq!(state.ping_cooldown_secs, 0);
    assert_eq!(
        state.apply(HostMessage::RefreshPingClicked, ""),
        vec![HostEffect::RefreshPing]
    );
}

#[test]
fn stop_confirmation_modal_and_transient_stopped_notice() {
    let mut state = HostState::from_config(&AppConfig::default());
    let _ = state.apply(HostMessage::ServerStarted(Ok(running_snapshot(0))), "");

    assert_eq!(
        state.apply(HostMessage::RequestStop, ""),
        Vec::<HostEffect>::new()
    );
    assert!(state.confirm_stop_open);

    assert_eq!(
        state.apply(HostMessage::CancelStop, ""),
        Vec::<HostEffect>::new()
    );
    assert!(!state.confirm_stop_open);
    assert!(state.is_running());

    let _ = state.apply(HostMessage::RequestStop, "");
    assert_eq!(
        state.apply(HostMessage::ConfirmStop, ""),
        vec![HostEffect::StopServer]
    );
    assert!(!state.confirm_stop_open);
    assert_eq!(state.phase, StartupPhase::Stopping);
    assert!(state.is_stopping());
    assert!(!state.is_starting());
    assert_ne!(state.status_badge, ServerStatusBadge::Starting);

    let stopped_effects = state.apply(HostMessage::ServerStopped, "");
    assert_eq!(
        stopped_effects,
        vec![HostEffect::SetTrayStatus(TrayStatus::Idle)]
    );
    assert_eq!(state.stopped_notice_secs, STOPPED_NOTICE_SECS);

    for _ in 0..STOPPED_NOTICE_SECS {
        let _ = state.tick_1s();
    }
    assert_eq!(state.stopped_notice_secs, 0);
}

#[test]
fn moderation_kick_ban_confirmation_without_reason_and_unban() {
    let mut state = HostState::from_config(&AppConfig::default());

    assert_eq!(
        state.apply(HostMessage::KickPlayer(42), ""),
        vec![HostEffect::KickPlayer { uid: 42 }]
    );

    let target = PendingBanTarget {
        uid: 42,
        display_name: "DriftFox".to_owned(),
        ea_account_id: Some("EA_42".to_owned()),
    };
    let _ = state.apply(HostMessage::RequestBan(target.clone()), "");
    assert_eq!(state.pending_ban.as_ref(), Some(&target));

    let _ = state.apply(HostMessage::CancelBan, "");
    assert!(state.pending_ban.is_none());

    let _ = state.apply(HostMessage::RequestBan(target), "");
    assert_eq!(
        state.apply(HostMessage::ConfirmBan, ""),
        vec![HostEffect::BanPlayer {
            uid: 42,
            ea_account_id: Some("EA_42".to_owned()),
        }]
    );
    assert!(state.pending_ban.is_none());

    assert_eq!(
        state.apply(HostMessage::UnbanAccount("EA_42".to_owned()), ""),
        vec![HostEffect::UnbanAccount {
            ea_account_id: "EA_42".to_owned(),
        }]
    );
}

#[test]
fn console_filtering_search_clear_and_copy_feedback() {
    let mut state = HostState::from_config(&AppConfig::default());
    state.console_entries = vec![
        LogEntry {
            timestamp_unix_ms: 1,
            level: LogLevel::Info,
            target: "rr_server".to_owned(),
            message: "Server started".to_owned(),
        },
        LogEntry {
            timestamp_unix_ms: 2,
            level: LogLevel::Warn,
            target: "rr_server".to_owned(),
            message: "Player DriftFox kicked".to_owned(),
        },
    ];

    assert_eq!(state.filtered_console_entries().len(), 2);
    let _ = state.apply(HostMessage::SetConsoleLevel(ConsoleLevelFilter::Warn), "");
    assert_eq!(state.filtered_console_entries().len(), 1);
    let _ = state.apply(HostMessage::ConsoleSearchChanged("driftfox".to_owned()), "");
    assert_eq!(state.filtered_console_entries().len(), 1);

    let copy_effects = state.apply(HostMessage::CopyConsole, "");
    assert!(matches!(
        copy_effects.as_slice(),
        [HostEffect::CopyToClipboard(text)] if text.contains("DriftFox")
    ));
    assert_eq!(state.copied_console_secs, COPY_FEEDBACK_SECS);

    let clear_effects = state.apply(HostMessage::ClearConsole, "");
    assert_eq!(clear_effects, vec![HostEffect::ClearConsole]);
    assert_eq!(state.console_entries, Vec::<LogEntry>::new());
}

#[tokio::test]
async fn live_host_runtime_starts_polls_and_shuts_down_cleanly() -> TestResult {
    let tmp = TempDir::new("live-runtime")?;
    let runtime = HostRuntime::new();
    let cfg = GameServerConfig::local_test(tmp.0.clone());

    let started = runtime
        .start_with_config(cfg)
        .await
        .map_err(|err| format!("failed to start host runtime: {}", err.summary))?;
    assert_eq!(started.telemetry.phase, StartupPhase::Running);
    assert_eq!(started.telemetry.online_players, 0);

    runtime.trigger_ping_refresh().await;
    let polled = runtime
        .poll_snapshot()
        .await
        .ok_or("expected active snapshot")?;
    assert_eq!(polled.telemetry.phase, StartupPhase::Running);

    runtime.clear_console().await;
    runtime.stop().await;
    assert!(runtime.poll_snapshot().await.is_none());
    Ok(())
}

#[tokio::test]
async fn host_ephemeral_ports_allow_auto_join_and_switching_to_another_server() -> TestResult {
    use rr_app::join::JoinRuntime;
    use rr_client::ClientIdentity;
    use rr_core::AppPaths;

    let tmp_host = TempDir::new("host-ephem")?;
    let tmp_remote = TempDir::new("remote-server")?;
    let host_rt = HostRuntime::new();
    let join_rt = JoinRuntime::new();

    let host_cfg = GameServerConfig::local_test(tmp_host.0.clone());
    let _ = host_rt
        .start_with_config(host_cfg)
        .await
        .map_err(|err| format!("failed to start local host: {}", err.summary))?;

    let (hosted_name, hosted_info, hosted_addr) = host_rt
        .active_local_endpoint()
        .await
        .ok_or("expected active local endpoint")?;

    let identity = ClientIdentity {
        ea_account_id: Some("EA_DUAL_1".to_owned()),
        persona_id: Some(90_001),
        display_name: "DualTester".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };

    // Host joins their own server cleanly with zero port conflict.
    let local_snap = join_rt
        .connect_local_host(
            hosted_name,
            hosted_info,
            hosted_addr,
            identity.clone(),
            AppPaths::from_root(&tmp_host.0),
        )
        .await
        .map_err(|err| format!("failed to auto-join own server: {err:?}"))?;
    assert!(local_snap.is_local_host);
    assert_eq!(host_rt.poll_snapshot().await.unwrap().telemetry.online_players, 1);

    // Host can switch to another server while keeping their own hosted server alive.
    let mut remote_cfg = GameServerConfig::local_test(tmp_remote.0.clone());
    remote_cfg.server_name = "Remote Test".to_owned();
    let remote_srv = GameServerHandle::start(remote_cfg).await?;
    let remote_snap = join_rt
        .connect_local_host(
            "Remote Test".to_owned(),
            remote_srv.endpoint_info(),
            remote_srv.iroh_node().endpoint_addr(),
            identity,
            AppPaths::from_root(&tmp_remote.0),
        )
        .await
        .map_err(|err| format!("failed to switch to second server: {err:?}"))?;
    assert_eq!(remote_snap.server_name, "Remote Test");
    assert_eq!(
        host_rt.poll_snapshot().await.unwrap().telemetry.phase,
        StartupPhase::Running
    );

    join_rt.disconnect().await;
    remote_srv.shutdown().await;
    host_rt.stop().await;
    Ok(())
}
