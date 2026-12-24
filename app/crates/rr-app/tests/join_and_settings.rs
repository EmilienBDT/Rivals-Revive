//! Pure state-machine tests for the `rr-app` Join and Settings tabs.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_api_types::{
    IROH_ALPN_STR, IrohEndpointInfo, PROTOCOL_VERSION, ServerEntry, ServerStatus, ServerVisibility,
    WireSessionPreference, WireSessionSummary,
};
use rr_app::join::{
    COPY_FEEDBACK_SECS, ConnectedServerSnapshot, DEFAULT_CUSTOM_LAUNCH_ARGS, JoinConnectFailure,
    JoinConnectionStatus, JoinEffect, JoinMessage, JoinState, PUBLIC_AUTO_REFRESH_SECS,
    REFRESH_COOLDOWN_SECS, SERVERS_PER_PAGE, SessionSelection, format_local_datetime_hm,
    format_local_time_hm,
};
use rr_app::settings::{SettingsEffect, SettingsMessage, SettingsState};
use rr_app::tray::TrayStatus;
use rr_client::PublicServerListing;
use rr_core::{AppConfig, AppPaths};
use rr_network::{PingStatus, RouteKind};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-join-settings-{label}-{}-{nanos}-{seq}",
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

fn sample_listing(id: &str, name: &str, official: bool) -> PublicServerListing {
    PublicServerListing {
        entry: ServerEntry {
            id: id.to_owned(),
            name: name.to_owned(),
            visibility: ServerVisibility::Public,
            official,
            current_players: 1,
            max_players: 0,
            status: ServerStatus::Online,
            endpoint: IrohEndpointInfo {
                endpoint_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
                relay_url: Some("https://relay.example.com".to_owned()),
                relay_only: true,
                alpn: IROH_ALPN_STR.to_owned(),
            },
            protocol_version: PROTOCOL_VERSION,
            updated_at_unix: 1_798_000_000,
        },
        ping: None,
        route: RouteKind::RelayDerp,
    }
}

fn sample_connected_snap() -> ConnectedServerSnapshot {
    ConnectedServerSnapshot {
        server_name: "Rivals Revive Official EU".to_owned(),
        is_local_host: false,
        local_peer_slot: 1,
        online_players: 1,
        max_players: 0,
        players: vec![rr_api_types::WireOnlinePlayer {
            peer_slot: 1,
            uid: Some(10),
            display_name: "EBONIGHTfr".to_owned(),
            in_game: true,
            session_gid: Some(1001),
        }],
        sessions: vec![WireSessionSummary {
            gid: 1001,
            name: "Public #1".to_owned(),
            is_public: true,
            host_uid: 10,
            host_name: "EBONIGHTfr".to_owned(),
            players: Vec::new(),
            player_count: 1,
            max_players: 6,
            migrated: false,
            joinable: true,
        }],
        hosts_redirect_active: true,
        hosts_warning: None,
    }
}

#[test]
fn public_servers_sort_official_first_filter_and_paginate_five_per_page() {
    let mut state = JoinState::from_config(&AppConfig::default());
    let servers = vec![
        sample_listing("c1", "Zenith", false),
        sample_listing("c2", "Apex", false),
        sample_listing("o2", "Official US", true),
        sample_listing("c3", "Delta", false),
        sample_listing("c4", "Coastal", false),
        sample_listing("c5", "Echo", false),
        sample_listing("o1", "Official EU", true),
    ];
    let _ = state.apply(JoinMessage::PublicDirectoryLoaded(Ok(servers)), "");

    let sorted = state.filtered_and_sorted_servers();
    assert_eq!(sorted[0].entry.name, "Official EU");
    assert_eq!(sorted[1].entry.name, "Official US");
    assert_eq!(sorted[2].entry.name, "Apex");
    assert_eq!(state.total_pages(), 2);
    assert_eq!(state.page_slice().len(), SERVERS_PER_PAGE);

    let _ = state.apply(JoinMessage::SelectPage(2), "");
    assert_eq!(state.page_slice().len(), 2);
    assert_eq!(state.page_slice()[1].entry.name, "Zenith");

    // Search resets to page 1.
    let _ = state.apply(JoinMessage::SearchChanged("official".to_owned()), "");
    assert_eq!(state.current_page, 1);
    assert_eq!(state.page_slice().len(), 2);

    // Custom page input keeps digits only.
    let _ = state.apply(JoinMessage::CustomPageInputChanged("9x".to_owned()), "");
    assert_eq!(state.custom_page_input, "9");
    let _ = state.apply(JoinMessage::CommitCustomPage, "");
    assert_eq!(state.current_page, 1);
}

#[test]
fn join_refresh_buttons_enforce_five_second_cooldown_and_60s_auto_refresh() {
    let mut state = JoinState::from_config(&AppConfig::default());
    let first = state.apply(JoinMessage::RefreshPublicClicked, "https://example.com");
    assert!(matches!(first.as_slice(), [JoinEffect::FetchPublicDirectory { .. }]));
    assert_eq!(state.public_refresh_cooldown_secs, REFRESH_COOLDOWN_SECS);
    assert_eq!(
        state.apply(JoinMessage::RefreshPublicClicked, "https://example.com"),
        Vec::<JoinEffect>::new()
    );

    let _ = state.apply(JoinMessage::PublicDirectoryLoaded(Ok(Vec::new())), "");
    assert_eq!(state.public_auto_refresh_countdown_secs, PUBLIC_AUTO_REFRESH_SECS);

    for _ in 0..59 {
        let _ = state.tick_1s("https://example.com");
    }
    assert_eq!(state.public_refresh_cooldown_secs, 0);
    let auto = state.tick_1s("https://example.com");
    assert!(matches!(auto.as_slice(), [JoinEffect::FetchPublicDirectory { .. }]));
}

#[test]
fn session_browser_supports_auto_existing_and_new_private_with_optional_password() {
    let mut state = JoinState::from_config(&AppConfig::default());
    let connected = state.apply(JoinMessage::ConnectionFinished(Ok(sample_connected_snap())), "");
    assert_eq!(connected, vec![JoinEffect::SetTrayStatus(TrayStatus::Connected)]);

    // Session refresh enforces its own 5s cooldown.
    assert_eq!(
        state.apply(JoinMessage::RefreshSessionsClicked, ""),
        vec![JoinEffect::RefreshSessions]
    );
    assert_eq!(
        state.apply(JoinMessage::RefreshSessionsClicked, ""),
        Vec::<JoinEffect>::new()
    );

    let _ = state.apply(JoinMessage::NewSessionNameChanged("Drift Night".to_owned()), "");
    let _ = state.apply(
        JoinMessage::NewSessionPasswordChanged("opt-pass".to_owned()),
        "",
    );
    assert_eq!(
        state.apply(JoinMessage::CopyNewSessionPassword, ""),
        vec![JoinEffect::CopyToClipboard("opt-pass".to_owned())]
    );
    assert_eq!(state.copied_new_session_password_secs, COPY_FEEDBACK_SECS);

    let pref_effects = state.apply(JoinMessage::SelectSession(SessionSelection::NewPrivate), "");
    assert_eq!(
        pref_effects,
        vec![JoinEffect::ApplySessionPreference {
            preference: WireSessionPreference::CreateNewPrivate,
            session_name: Some("Drift Night".to_owned()),
            session_password: Some("opt-pass".to_owned()),
        }]
    );

    let existing_effects =
        state.apply(JoinMessage::SelectSession(SessionSelection::Existing(1001)), "");
    assert_eq!(
        existing_effects,
        vec![JoinEffect::ApplySessionPreference {
            preference: WireSessionPreference::JoinSession { gid: 1001 },
            session_name: None,
            session_password: None,
        }]
    );
}

#[test]
fn fps_cap_accepts_digits_only_and_updates_preview_strictly_on_commit() {
    let mut state = JoinState::from_config(&AppConfig::default());
    assert_eq!(state.custom_args, DEFAULT_CUSTOM_LAUNCH_ARGS);
    assert_eq!(state.fps_preview_text(), "Leave empty to use default game cap");

    // Typing filters non-digits and does NOT change preview yet.
    let _ = state.apply(JoinMessage::FpsCapChanged("6a0!".to_owned()), "");
    assert_eq!(state.fps_cap_input, "60");
    assert!(state.fps_cap_dirty);
    assert_eq!(state.fps_preview_text(), "Leave empty to use default game cap");

    // Commit (blur / submit) updates preview.
    let _ = state.apply(JoinMessage::CommitFpsCap, "");
    assert!(!state.fps_cap_dirty);
    assert_eq!(
        state.fps_preview_text(),
        "Adds: -GameTime.MaxSimFps 60 -GameTime.ForceSimRate 60+"
    );

    // Out-of-range FPS cap reports validation error cleanly.
    let _ = state.apply(JoinMessage::FpsCapChanged("999".to_owned()), "");
    let _ = state.apply(JoinMessage::CommitFpsCap, "");
    assert_eq!(state.committed_fps_cap, None);
    assert!(state.fps_cap_error.is_some());
}

#[test]
fn private_join_validation_copy_and_blocked_state_handling() {
    let mut state = JoinState::from_config(&AppConfig::default());
    let _ = state.apply(JoinMessage::PrivateNameChanged("ab".to_owned()), "");
    assert_eq!(
        state.apply(JoinMessage::JoinPrivateClicked, "https://example.com"),
        Vec::<JoinEffect>::new()
    );
    assert!(matches!(state.connection, JoinConnectionStatus::Error(_)));

    let _ = state.apply(JoinMessage::PrivateNameChanged("Friends Room".to_owned()), "");
    let _ = state.apply(JoinMessage::PrivatePasswordChanged("secret-pw".to_owned()), "");
    assert_eq!(
        state.apply(JoinMessage::CopyPrivatePassword, ""),
        vec![JoinEffect::CopyToClipboard("secret-pw".to_owned())]
    );
    assert_eq!(state.copied_private_password_secs, COPY_FEEDBACK_SECS);

    let effects = state.apply(JoinMessage::JoinPrivateClicked, "https://example.com");
    assert!(matches!(effects.as_slice(), [JoinEffect::ConnectPrivate { .. }]));

    let blocked = state.apply(
        JoinMessage::ConnectionFinished(Err(JoinConnectFailure::Blocked {
            ea_account_id: "EA_BAN_1".to_owned(),
        })),
        "",
    );
    assert_eq!(blocked, vec![JoinEffect::SetTrayStatus(TrayStatus::Idle)]);
    assert!(matches!(state.connection, JoinConnectionStatus::Blocked(_)));
}

#[test]
fn settings_profile_nickname_avatar_updates_and_bug_report_flow() -> TestResult {
    let tmp = TempDir::new("settings")?;
    let paths = AppPaths::from_root(&tmp.0);
    let cfg = AppConfig::default();
    let mut state = SettingsState::from_config(&cfg, &paths);

    // EA identity sets default nickname when custom nickname is blank.
    state.apply_ea_identity(
        Some("EA_Default".to_owned()),
        Some("EA_12345".to_owned()),
        Some(999),
    );
    assert_eq!(state.effective_display_name(), "EA_Default");

    let _ = state.apply(SettingsMessage::NicknameChanged("EBONIGHTfr".to_owned()));
    assert_eq!(
        state.apply(SettingsMessage::SaveNickname),
        vec![SettingsEffect::PersistNickname(Some("EBONIGHTfr".to_owned()))]
    );
    assert_eq!(state.effective_display_name(), "EBONIGHTfr");

    // Avatar processed propagates JPEG bytes to host; removal clears both.
    let sync = state.apply(SettingsMessage::AvatarProcessed(Ok(Some((
        vec![1, 2, 3],
        vec![0xFF, 0xD8, 0xFF],
    )))));
    assert_eq!(
        sync,
        vec![SettingsEffect::SyncAvatarToHost(Some(vec![0xFF, 0xD8, 0xFF]))]
    );
    assert_eq!(
        state.apply(SettingsMessage::RemoveAvatarClicked),
        vec![
            SettingsEffect::RemoveLocalAvatar,
            SettingsEffect::SyncAvatarToHost(None),
        ]
    );
    assert_eq!(state.avatar_ui_png, None);

    assert_eq!(
        state.apply(SettingsMessage::ToggleAutoCheck(false)),
        vec![SettingsEffect::PersistAutoCheck(false)]
    );
    assert_eq!(
        state.apply(SettingsMessage::BugReportGenerated(Ok("REPORT".to_owned()))),
        vec![SettingsEffect::CopyToClipboard("REPORT".to_owned())]
    );
    Ok(())
}

#[test]
fn local_time_formatters_omit_seconds() {
    let en_hm = format_local_time_hm(1_798_000_000, "en");
    assert_eq!(en_hm.matches(':').count(), 1);
    assert!(en_hm.ends_with("AM") || en_hm.ends_with("PM"));

    let fr_hm = format_local_time_hm(1_798_000_000, "fr");
    assert_eq!(fr_hm.matches(':').count(), 1);
    assert!(!fr_hm.ends_with("AM") && !fr_hm.ends_with("PM"));

    let en_dt = format_local_datetime_hm(1_798_000_000, "en");
    assert_eq!(en_dt.matches(':').count(), 1);
}

#[test]
fn directory_refresh_preserves_cached_ping_when_relay_probe_is_skipped() {
    let mut state = JoinState::from_config(&AppConfig::default());
    let mut initial_item = sample_listing("off_eu", "Rivals Revive Official EU", true);
    initial_item.ping = Some(PingStatus::Reachable { rtt_ms: 42 });
    let _ = state.apply(JoinMessage::PublicDirectoryLoaded(Ok(vec![initial_item])), "");
    assert_eq!(
        state.public_servers[0].ping,
        Some(PingStatus::Reachable { rtt_ms: 42 })
    );

    // Refresh without relay probe (as happens while connected) preserves cached ping & route.
    let mut updated_item = sample_listing("off_eu", "Rivals Revive Official EU", true);
    updated_item.ping = None;
    updated_item.route = RouteKind::Unknown;
    let _ = state.apply(JoinMessage::PublicDirectoryLoaded(Ok(vec![updated_item])), "");
    assert_eq!(
        state.public_servers[0].ping,
        Some(PingStatus::Reachable { rtt_ms: 42 })
    );
    assert_eq!(state.public_servers[0].route, RouteKind::RelayDerp);
}
