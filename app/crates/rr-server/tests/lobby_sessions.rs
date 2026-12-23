//! Exhaustive integration tests for `rr-server`'s multi-session `LobbyManager`,
//! strict 6-player-per-session limit, unlimited (`0`) vs finite server caps,
//! in-app session browser preferences (`SessionJoinPreference`), official EA
//! session mechanics, atomic persistence, and live multi-client TLS routing.

use std::collections::BTreeSet;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rr_protocol::blaze::common::IpPairAddr;
use rr_protocol::blaze::{
    BlazeSessionState, CMD_AUTH_ORIGIN_LOGIN, COMP_AUTHENTICATION, DEFAULT_PLAYER_EMAIL,
};
use rr_protocol::bytevault::JPEG_MAGIC;
use rr_protocol::fire2::{Fire2Frame, Fire2MessageType};
use rr_protocol::gamemanager::{
    CMD_ADVANCE_GAME_STATE, CMD_CREATE_GAME, CMD_RESET_DEDICATED_SERVER, CMD_START_MATCHMAKING,
    CMD_UPDATE_HOST_MIGRATION_STATUS, COMP_GAME_MANAGER, GameManagerConfig, GameState,
    HostMigrationType, NOTIFY_GAME_SETUP, NOTIFY_HOST_MIGRATION_FINISHED,
    NOTIFY_HOST_MIGRATION_START, NOTIFY_PLATFORM_HOST_INITIALIZED, NOTIFY_PLAYER_JOINING,
    NOTIFY_PLAYER_REMOVED, REJOIN_GRACE_SECS, SESSION_MAX_PLAYERS as GM_SESSION_MAX,
    SessionJoinPreference,
};
use rr_protocol::nfs::{
    CMD_GAME_REPORTING_SUBMIT, COMP_GAME_REPORTING, ParsedGameReport, PlayerReportEntry,
    PlayerStatsStore,
};
use rr_protocol::tdf::{
    TdfField, TdfListItem, TdfValue, TdfWireType, decode_tdf, encode_tdf, find_field, tdf_tag,
};
use rr_protocol::tls::{VER_TLS11, connect_tls11_rc4_client};
use rr_server::{
    GameServerConfig, GameServerHandle, LobbyConfig, LobbyManager, LobbyProfileStore,
    MAX_AVATAR_BYTES, PeerRouteMode, PlayerPeerMetadata, SESSION_MAX_PLAYERS, ServerError,
};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> TestResult<PathBuf> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rivals-revive-lobby-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn test_addr(index: u32) -> IpPairAddr {
    let octet = u8::try_from((index % 250) + 1).unwrap_or(1);
    IpPairAddr::single(Ipv4Addr::new(192, 0, 2, octet), 3659)
}

fn make_session(uid: i64, name: &str, ip_idx: u32) -> BlazeSessionState {
    let mut s = BlazeSessionState::new(Ipv4Addr::new(
        192,
        0,
        2,
        u8::try_from((ip_idx % 250) + 1).unwrap_or(1),
    ));
    s.uid = Some(uid);
    s.persona = Some(name.to_owned());
    DEFAULT_PLAYER_EMAIL.clone_into(&mut s.email);
    s.addr = test_addr(ip_idx);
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

fn mm_frame(
    seq: u16,
    name: &str,
    pmax: i64,
    addr: IpPairAddr,
    avoid_gids: &[i64],
) -> TestResult<Fire2Frame> {
    let mut crit = vec![TdfField::list_struct(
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
    if !avoid_gids.is_empty() {
        crit.insert(
            0,
            TdfField::structure(
                tdf_tag(b"AGAM"),
                vec![TdfField::list_int(
                    tdf_tag(b"GIDL"),
                    avoid_gids.iter().copied(),
                )],
            ),
        );
    }
    let payload = encode_tdf(&[
        TdfField::structure(tdf_tag(b"CRIT"), crit),
        TdfField::int(tdf_tag(b"DUR "), 6000),
        TdfField::string(tdf_tag(b"GNAM"), name),
        TdfField::int(tdf_tag(b"GSET"), 287),
        TdfField::string(tdf_tag(b"GVER"), "1.0.0"),
        TdfField::int(tdf_tag(b"MODE"), 3),
        TdfField::int(tdf_tag(b"NTOP"), 0),
        TdfField::int(tdf_tag(b"PMAX"), pmax),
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

fn create_game_frame(
    cmd: u16,
    seq: u16,
    name: &str,
    membership: &str,
    pmax: i64,
    pcap: &[i64],
    addr: IpPairAddr,
) -> TestResult<Fire2Frame> {
    let payload = encode_tdf(&[
        TdfField::new(
            tdf_tag(b"ATTR"),
            TdfValue::Map {
                key_type: TdfWireType::String,
                val_type: TdfWireType::String,
                entries: vec![(
                    TdfValue::String("gameMembershipRequirements".to_owned()),
                    TdfValue::String(membership.to_owned()),
                )],
            },
        ),
        TdfField::string(tdf_tag(b"GNAM"), name),
        TdfField::int(
            tdf_tag(b"GSET"),
            if membership == "Public" { 287 } else { 276 },
        ),
        addr.to_hnet_list_field(tdf_tag(b"HNET")),
        TdfField::int(tdf_tag(b"NTOP"), 0),
        TdfField::list_int(tdf_tag(b"PCAP"), pcap.iter().copied()),
        TdfField::int(tdf_tag(b"PMAX"), pmax),
        TdfField::int(tdf_tag(b"PRES"), 1),
        TdfField::list_int(tdf_tag(b"TIDS"), [65_535]),
        TdfField::int(tdf_tag(b"VOIP"), 0),
        TdfField::string(tdf_tag(b"VSTR"), "1.0.0"),
    ])?;
    Ok(Fire2Frame::request(COMP_GAME_MANAGER, cmd, seq, payload))
}

fn advance_state_frame(seq: u16, gid: i64, state: GameState) -> TestResult<Fire2Frame> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), gid),
        TdfField::int(tdf_tag(b"GSTA"), state.as_i64()),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_ADVANCE_GAME_STATE,
        seq,
        payload,
    ))
}

fn migration_status_frame(seq: u16, gid: i64, mtyp: HostMigrationType) -> TestResult<Fire2Frame> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), gid),
        TdfField::int(tdf_tag(b"MTYP"), mtyp.as_i64()),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_UPDATE_HOST_MIGRATION_STATUS,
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
        return Err("missing GAME struct in NotifyGameSetup".into());
    };
    match find_field(game, tdf_tag(b"GID ")) {
        Some(TdfValue::Int(gid)) => Ok(*gid),
        _ => Err("missing GID in GAME struct".into()),
    }
}

fn login_and_join(
    mgr: &mut LobbyManager,
    uid: i64,
    name: &str,
    ip_idx: u32,
    pmax: i64,
    now_secs: i64,
) -> TestResult<(BlazeSessionState, mpsc::UnboundedReceiver<Fire2Frame>, i64)> {
    let mut sess = make_session(uid, name, ip_idx);
    let (tx, rx) = mpsc::unbounded_channel();
    mgr.handle_blaze_frame(&mut sess, &login_frame(1, "tok")?, Some(&tx), now_secs)?;
    let addr = sess.addr;
    let out = mgr.handle_blaze_frame(
        &mut sess,
        &mm_frame(2, name, pmax, addr, &[])?,
        Some(&tx),
        now_secs,
    )?;
    let gid = extract_setup_gid(&out.direct_notifications)?;
    // Advance newly created sessions to InGame so subsequent players can join them.
    if mgr
        .game_manager()
        .game(gid)
        .is_some_and(|g| g.players.len() == 1)
    {
        mgr.handle_blaze_frame(
            &mut sess,
            &advance_state_frame(3, gid, GameState::InGame)?,
            Some(&tx),
            now_secs,
        )?;
    }
    Ok((sess, rx, gid))
}

#[test]
fn unlimited_server_splits_13_players_into_three_sessions_6_6_1() -> TestResult {
    let mut mgr = LobbyManager::new(LobbyConfig::default(), None)?;
    assert_eq!(mgr.server_max_players(), 0);
    assert_eq!(SESSION_MAX_PLAYERS, 6);
    assert_eq!(GM_SESSION_MAX, 6);

    for i in 1_u32..=13 {
        let uid = i64::from(i) * 100;
        let _ = login_and_join(&mut mgr, uid, &format!("Racer{i}"), i, 12, 1_000)?;
    }

    let snap = mgr.snapshot();
    assert_eq!(snap.online_players, 13);
    assert_eq!(snap.server_max_players, 0);
    assert_eq!(snap.active_sessions, 3);
    let counts: Vec<usize> = snap.sessions.iter().map(|s| s.player_count).collect();
    assert_eq!(counts, vec![6, 6, 1]);
    for s in &snap.sessions {
        assert_eq!(s.max_players, 6);
    }
    Ok(())
}

#[test]
fn slot_refill_voluntary_leave_grace_and_empty_session_destruction() -> TestResult {
    let mut mgr = LobbyManager::new(LobbyConfig::default(), None)?;
    let mut sessions = Vec::new();
    for i in 1_u32..=7 {
        let uid = i64::from(i) * 100;
        let (sess, _rx, gid) = login_and_join(&mut mgr, uid, &format!("P{i}"), i, 6, 1_000)?;
        sessions.push((sess, gid));
    }
    let gid1 = sessions[0].1;
    let gid2 = sessions[6].1;
    assert_ne!(gid1, gid2);
    assert_eq!(
        mgr.game_manager().game(gid1).map(|g| g.players.len()),
        Some(6)
    );
    assert_eq!(
        mgr.game_manager().game(gid2).map(|g| g.players.len()),
        Some(1)
    );

    // Player 6 drops abruptly -> frees slot in Session 1 -> Player 8 refills Session 1.
    mgr.disconnect_player(600, 1_010)?;
    assert_eq!(
        mgr.game_manager().game(gid1).map(|g| g.players.len()),
        Some(5)
    );
    let (_s8, _rx8, gid8) = login_and_join(&mut mgr, 800, "P8", 8, 6, 1_011)?;
    assert_eq!(gid8, gid1);
    assert_eq!(
        mgr.game_manager().game(gid1).map(|g| g.players.len()),
        Some(6)
    );

    // Player 7 disconnects from Session 2 -> empty Session 2 is auto-destroyed.
    mgr.disconnect_player(700, 1_012)?;
    assert!(mgr.game_manager().game(gid2).is_none());
    assert_eq!(mgr.active_session_count(), 1);

    // Voluntary leave grace check: Player 8 voluntarily leaves via `leaveGameByGroup` (4/22).
    let leave_frame = Fire2Frame::request(
        COMP_GAME_MANAGER,
        22,
        10,
        encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid1),
            TdfField::int(tdf_tag(b"REAS"), 7),
        ])?,
    );
    let mut s8 = make_session(800, "P8", 8);
    mgr.handle_blaze_frame(&mut s8, &leave_frame, None, 1_020)?;
    assert!(mgr.game_manager().left_ago(800, gid1, 1_030).is_some());
    assert!(
        mgr.game_manager()
            .left_ago(800, gid1, 1_020 + REJOIN_GRACE_SECS + 1)
            .is_none()
    );
    Ok(())
}

#[test]
fn bounded_server_caps_1_and_8_enforce_server_full_and_recover_on_leave() -> TestResult {
    // Cap = 1.
    let mut mgr1 = LobbyManager::new(
        LobbyConfig {
            server_max_players: 1,
            ..LobbyConfig::default()
        },
        None,
    )?;
    let _ = login_and_join(&mut mgr1, 100, "Solo", 1, 6, 1_000)?;
    let mut s2 = make_session(200, "Blocked", 2);
    let err = mgr1
        .handle_blaze_frame(&mut s2, &login_frame(1, "tok")?, None, 1_001)
        .err()
        .ok_or("expected ServerFull for cap=1")?;
    assert!(matches!(
        err,
        ServerError::ServerFull { current: 1, max: 1 }
    ));
    assert!(err.is_user_fixable());
    mgr1.disconnect_player(100, 1_002)?;
    mgr1.handle_blaze_frame(&mut s2, &login_frame(2, "tok")?, None, 1_003)?;
    assert_eq!(mgr1.online_count(), 1);

    // Cap = 8 -> splits into 6 + 2, blocks 9th player, recovers when 1 leaves.
    let mut mgr8 = LobbyManager::new(
        LobbyConfig {
            server_max_players: 8,
            ..LobbyConfig::default()
        },
        None,
    )?;
    for i in 1_u32..=8 {
        let _ = login_and_join(&mut mgr8, i64::from(i) * 100, &format!("P{i}"), i, 6, 1_000)?;
    }
    let counts: Vec<usize> = mgr8
        .snapshot()
        .sessions
        .iter()
        .map(|s| s.player_count)
        .collect();
    assert_eq!(counts, vec![6, 2]);
    let mut s9 = make_session(900, "P9", 9);
    assert!(matches!(
        mgr8.handle_blaze_frame(&mut s9, &login_frame(1, "tok")?, None, 1_001),
        Err(ServerError::ServerFull { current: 8, max: 8 })
    ));
    mgr8.disconnect_player(800, 1_002)?;
    let (_s9, _rx9, _gid9) = login_and_join(&mut mgr8, 900, "P9", 9, 6, 1_003)?;
    assert_eq!(mgr8.online_count(), 8);
    Ok(())
}

#[test]
fn max_players_3_allows_manual_session_browser_creation_selection_and_private_sessions()
-> TestResult {
    let mut mgr = LobbyManager::new(
        LobbyConfig {
            server_max_players: 3,
            ..LobbyConfig::default()
        },
        None,
    )?;

    // Player 1 creates Session 1 (public, 1/6).
    let (mut s1, _rx1, gid1) = login_and_join(&mut mgr, 100, "Host1", 1, 6, 1_000)?;

    // Player 2 explicitly creates Session 2 (public, 1/6) even though Session 1 is open.
    mgr.set_join_preference(200, SessionJoinPreference::CreateNewPublic);
    assert_eq!(
        mgr.peek_join_preference(200),
        SessionJoinPreference::CreateNewPublic
    );
    let (_s2, _rx2, gid2) = login_and_join(&mut mgr, 200, "Host2", 2, 6, 1_001)?;
    assert_ne!(gid1, gid2);
    // One-shot preference must be consumed immediately after startMatchmaking.
    assert_eq!(mgr.peek_join_preference(200), SessionJoinPreference::Auto);

    let public_list = mgr.list_public_sessions();
    assert_eq!(public_list.len(), 2);
    assert_eq!(public_list[0].player_count, 1);
    assert_eq!(public_list[1].player_count, 1);
    assert_eq!(mgr.online_count(), 2);

    // Player 3 chooses Session 2 specifically via the in-app session browser -> 2/6 in Session 2.
    mgr.set_join_preference(300, SessionJoinPreference::JoinSession(gid2));
    let (_s3, _rx3, chosen3) = login_and_join(&mut mgr, 300, "BrowserJoiner", 3, 6, 1_002)?;
    assert_eq!(chosen3, gid2);
    assert_eq!(
        mgr.game_manager().game(gid1).map(|g| g.players.len()),
        Some(1)
    );
    assert_eq!(
        mgr.game_manager().game(gid2).map(|g| g.players.len()),
        Some(2)
    );
    assert_eq!(mgr.online_count(), 3);

    // Player 4 is blocked by server_max_players = 3.
    let mut s4 = make_session(400, "Excess", 4);
    assert!(matches!(
        mgr.handle_blaze_frame(&mut s4, &login_frame(1, "tok")?, None, 1_003),
        Err(ServerError::ServerFull { current: 3, max: 3 })
    ));

    // Player 1 disconnects -> Player 4 enters and creates a private session hidden from browser.
    mgr.disconnect_player(100, 1_004)?;
    let _ = s1.uid.take();
    mgr.set_join_preference(400, SessionJoinPreference::CreateNewPrivate);
    let (_s4, _rx4, gid_prv) = login_and_join(&mut mgr, 400, "PrivateHost", 4, 6, 1_005)?;
    assert!(
        mgr.list_public_sessions()
            .iter()
            .all(|s| s.gid != gid_prv && s.is_public)
    );
    assert_eq!(mgr.active_session_count(), 2);

    // Fallback test: targeting a non-existent session falls back to Auto (gid2).
    mgr.disconnect_player(300, 1_006)?;
    mgr.set_join_preference(500, SessionJoinPreference::JoinSession(999_999));
    let (_s5, _rx5, chosen5) = login_and_join(&mut mgr, 500, "Fallback", 5, 6, 1_007)?;
    assert_eq!(chosen5, gid2);
    Ok(())
}

#[test]
fn client_capacity_above_six_is_clamped_to_six_across_all_commands() -> TestResult {
    let mut mgr = LobbyManager::new(LobbyConfig::default(), None)?;
    let mut sess = make_session(100, "ClampHost", 1);
    mgr.handle_blaze_frame(&mut sess, &login_frame(1, "tok")?, None, 1_000)?;

    let addr = sess.addr;
    // createGame with PMAX=12, PCAP=[12,0,0,0].
    let create_out = mgr.handle_blaze_frame(
        &mut sess,
        &create_game_frame(CMD_CREATE_GAME, 2, "CG", "Public", 12, &[12, 0, 0, 0], addr)?,
        None,
        1_001,
    )?;
    let gid_create = extract_setup_gid(&create_out.direct_notifications)?;
    assert_eq!(
        mgr.game_manager()
            .game(gid_create)
            .map(|g| g.params.max_players),
        Some(6)
    );

    // resetDedicatedServer with PMAX=0, PCAP=[20,0,0,0].
    let reset_out = mgr.handle_blaze_frame(
        &mut sess,
        &create_game_frame(
            CMD_RESET_DEDICATED_SERVER,
            3,
            "RD",
            "Private",
            0,
            &[20, 0, 0, 0],
            addr,
        )?,
        None,
        1_002,
    )?;
    let gid_reset = extract_setup_gid(&reset_out.direct_notifications)?;
    assert_eq!(
        mgr.game_manager()
            .game(gid_reset)
            .map(|g| g.params.max_players),
        Some(6)
    );

    // startMatchmaking with PMAX=50.
    let mm_out =
        mgr.handle_blaze_frame(&mut sess, &mm_frame(4, "MM", 50, addr, &[])?, None, 1_003)?;
    let gid_mm = extract_setup_gid(&mm_out.direct_notifications)?;
    assert_eq!(
        mgr.game_manager()
            .game(gid_mm)
            .map(|g| g.params.max_players),
        Some(6)
    );
    Ok(())
}

#[test]
fn official_ea_mechanics_host_migration_two_phase_and_15s_safety_timeout() -> TestResult {
    let mut mgr = LobbyManager::new(
        LobbyConfig {
            game_manager: GameManagerConfig {
                migration_timeout_secs: 15,
                ..GameManagerConfig::default()
            },
            ..LobbyConfig::default()
        },
        None,
    )?;
    let (_s1, _rx1, gid) = login_and_join(&mut mgr, 100, "Host", 1, 6, 1_000)?;
    let (mut s2, mut rx2, gid2) = login_and_join(&mut mgr, 200, "Peer2", 2, 6, 1_001)?;
    let (_s3, mut rx3, gid3) = login_and_join(&mut mgr, 300, "Peer3", 3, 6, 1_002)?;
    assert_eq!(gid, gid2);
    assert_eq!(gid, gid3);

    // Drain join notifications on Peer2 before host leaves.
    while rx2.try_recv().is_ok() {}
    while rx3.try_recv().is_ok() {}

    // Host disconnects -> 2-phase migration starts (4/70 then 4/40) and OGHI stays 100.
    let (_notes, started) = mgr.disconnect_player(100, 1_010)?;
    assert_eq!(started, vec![gid]);
    let f1 = rx2.try_recv()?;
    let f2 = rx2.try_recv()?;
    assert_eq!(f1.command, NOTIFY_HOST_MIGRATION_START);
    assert_eq!(f2.command, NOTIFY_PLAYER_REMOVED);
    assert_eq!(
        mgr.game_manager().game(gid).map(|g| g.creator_uid),
        Some(100)
    );
    assert_eq!(mgr.game_manager().game(gid).map(|g| g.host_uid), Some(200));

    // Phase 1: Platform reported -> 4/71 emitted, still migrating.
    let plat_out = mgr.handle_blaze_frame(
        &mut s2,
        &migration_status_frame(10, gid, HostMigrationType::Platform)?,
        None,
        1_011,
    )?;
    assert!(
        plat_out
            .direct_notifications
            .iter()
            .any(|f| f.command == NOTIFY_PLATFORM_HOST_INITIALIZED)
    );
    assert_eq!(
        mgr.game_manager().game(gid).map(|g| g.state),
        Some(GameState::Migrating)
    );

    // Phase 2: Topology reported -> 4/60 emitted and InGame restored.
    let topo_out = mgr.handle_blaze_frame(
        &mut s2,
        &migration_status_frame(11, gid, HostMigrationType::Topology)?,
        None,
        1_012,
    )?;
    assert!(
        topo_out
            .direct_notifications
            .iter()
            .any(|f| f.command == NOTIFY_HOST_MIGRATION_FINISHED)
    );
    assert_eq!(
        mgr.game_manager().game(gid).map(|g| g.state),
        Some(GameState::InGame)
    );

    // Second host (200) drops and new host (300) stalls -> 15s safety timer finishes migration.
    while rx3.try_recv().is_ok() {}
    mgr.disconnect_player(200, 1_020)?;
    assert_eq!(
        mgr.tick_migrations(1_034)?.len(),
        0,
        "must not force before 15s"
    );
    let forced = mgr.tick_migrations(1_035)?;
    assert!(
        forced
            .iter()
            .any(|n| n.recipient_uid == 300 && n.frame.command == NOTIFY_HOST_MIGRATION_FINISHED)
    );
    assert_eq!(
        mgr.game_manager().game(gid).map(|g| g.state),
        Some(GameState::InGame)
    );
    Ok(())
}

#[test]
fn strict_inter_session_notification_isolation() -> TestResult {
    let mut mgr = LobbyManager::new(LobbyConfig::default(), None)?;
    let (_s1, mut rx1, gid1) = login_and_join(&mut mgr, 100, "S1Host", 1, 6, 1_000)?;
    mgr.set_join_preference(200, SessionJoinPreference::CreateNewPublic);
    let (_s2, mut rx2, gid2) = login_and_join(&mut mgr, 200, "S2Host", 2, 6, 1_001)?;
    assert_ne!(gid1, gid2);
    while rx1.try_recv().is_ok() {}
    while rx2.try_recv().is_ok() {}

    // Player 3 joins Session 2 -> Session 2 host receives NotifyPlayerJoining; Session 1 receives nothing.
    mgr.set_join_preference(300, SessionJoinPreference::JoinSession(gid2));
    let (_s3, _rx3, joined) = login_and_join(&mut mgr, 300, "S2Guest", 3, 6, 1_002)?;
    assert_eq!(joined, gid2);

    assert!(rx1.try_recv().is_err(), "Session 1 must stay isolated");
    let mut saw_joining = false;
    while let Ok(frame) = rx2.try_recv() {
        if frame.component == COMP_GAME_MANAGER && frame.command == NOTIFY_PLAYER_JOINING {
            saw_joining = true;
        }
    }
    assert!(
        saw_joining,
        "Session 2 host must receive NotifyPlayerJoining"
    );
    Ok(())
}

#[test]
fn atomic_persistence_of_profiles_avatars_and_stats_across_restart() -> TestResult {
    let dir = unique_temp_dir("persist")?;
    let mut valid_jpeg = JPEG_MAGIC.to_vec();
    valid_jpeg.extend_from_slice(&[0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00]);

    let digest = {
        let mut mgr = LobbyManager::new(LobbyConfig::default(), Some(&dir))?;
        let mut sess = make_session(777, "PersistentRacer", 7);
        mgr.handle_blaze_frame(&mut sess, &login_frame(1, "tok")?, None, 1_700_000_000)?;
        mgr.update_peer_metadata(
            777,
            PlayerPeerMetadata {
                ea_account_id: Some("EA-100200300".to_owned()),
                iroh_endpoint_id: Some("a".repeat(64)),
                route_mode: PeerRouteMode::DerpRelay,
                peer_slot: Some(1),
            },
        );

        // Reject invalid magic & oversized avatar payloads.
        assert!(
            mgr.store_player_avatar(777, b"not-a-jpeg".to_vec())
                .is_err()
        );
        let mut huge = JPEG_MAGIC.to_vec();
        huge.resize(MAX_AVATAR_BYTES + 1, 0xAA);
        assert!(mgr.store_player_avatar(777, huge).is_err());

        let sha = mgr.store_player_avatar(777, valid_jpeg.clone())?;

        // Persist a GameReporting entry to verify stats reload.
        let mut store = PlayerStatsStore::open(&dir);
        let mut ints = std::collections::BTreeMap::new();
        ints.insert("speed".to_owned(), 385);
        let mut players = std::collections::BTreeMap::new();
        players.insert(
            777,
            PlayerReportEntry {
                entity_id: 42,
                ints,
                floats: std::collections::BTreeMap::new(),
                strings: std::collections::BTreeMap::new(),
            },
        );
        store.record_report(
            &ParsedGameReport {
                category: "SpeedCameras001".to_owned(),
                finished: 1,
                grid: 9,
                tdf_id: 0xF3E3_0E29,
                players,
            },
            1_700_000_010,
        )?;
        // Also ensure unknown GameReporting frames route cleanly through LobbyManager.
        let gr_frame =
            Fire2Frame::request(COMP_GAME_REPORTING, CMD_GAME_REPORTING_SUBMIT, 5, vec![]);
        let gr_out = mgr.handle_blaze_frame(&mut sess, &gr_frame, None, 1_700_000_011)?;
        assert!(gr_out.reply.is_some());

        sha
    };

    // Ensure no `.tmp` files remain under lobby/.
    let lobby_store = LobbyProfileStore::from_data_root(&dir);
    for entry in fs::read_dir(lobby_store.root())? {
        let entry_path = entry?.path();
        assert!(
            !entry_path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp")),
            "leftover temp file: {}",
            entry_path.display()
        );
    }

    // Reload from disk and verify profile, avatar bytes/SHA, and stats survived restart.
    let reloaded = LobbyManager::new(LobbyConfig::default(), Some(&dir))?;
    let prof = reloaded
        .known_profiles()
        .get(&777)
        .ok_or("missing reloaded profile 777")?;
    assert_eq!(prof.display_name, "PersistentRacer");
    assert_eq!(prof.ea_account_id.as_deref(), Some("EA-100200300"));
    assert_eq!(prof.avatar_sha256.as_deref(), Some(digest.as_str()));
    assert_eq!(
        reloaded.bytevault().picture(777),
        Some(valid_jpeg.as_slice())
    );
    assert!(reloaded.stats_store().player_state(777).is_some());

    // Corrupted known_players.json recovers cleanly to an empty map without panicking.
    fs::write(lobby_store.profiles_file(), "{ broken-json")?;
    let recovered = LobbyManager::new(LobbyConfig::default(), Some(&dir))?;
    assert!(recovered.known_profiles().is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn live_game_server_handle_routes_two_tls_blaze_clients_into_shared_lobby() -> TestResult {
    let dir = unique_temp_dir("live-tls")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(dir.clone())).await?;
    let blaze_addr = server.bound_addrs().blaze_tcp;

    // Connect Client 1 over real TLS 1.1 RC4 on the Blaze port.
    let tcp1 = TcpStream::connect(blaze_addr).await?;
    let (mut tls1, _) = connect_tls11_rc4_client(tcp1, VER_TLS11).await?;
    tls1.write_app_data(&login_frame(1, "c1")?.encode()?)
        .await?;
    let mut uid1_buf = tokio::time::timeout(Duration::from_secs(2), tls1.read_app_data())
        .await??
        .ok_or("client 1 closed")?;
    let (login_reply1, consumed) =
        Fire2Frame::try_decode_prefix(&uid1_buf)?.ok_or("incomplete login reply 1")?;
    uid1_buf.drain(..consumed);
    assert_eq!(login_reply1.msg_type, Fire2MessageType::Reply);

    // Connect Client 2 over a separate real TLS 1.1 RC4 connection.
    let tcp2 = TcpStream::connect(blaze_addr).await?;
    let (mut tls2, _) = connect_tls11_rc4_client(tcp2, VER_TLS11).await?;
    tls2.write_app_data(&login_frame(1, "c2")?.encode()?)
        .await?;
    let _ = tokio::time::timeout(Duration::from_secs(2), tls2.read_app_data())
        .await??
        .ok_or("client 2 closed")?;

    // Both clients must be visible inside the SAME shared LobbyManager.
    let snap = server.lobby().lock().await.snapshot();
    assert_eq!(snap.online_players, 2);
    assert_eq!(snap.players.len(), 2);

    drop(tls1);
    drop(tls2);
    // Allow disconnect cleanup to run, then shut down cleanly.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.lobby().lock().await.online_count(), 0);
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn burst_stress_30_players_preserves_all_lobby_and_session_invariants() -> TestResult {
    let mut mgr = LobbyManager::new(LobbyConfig::default(), None)?;
    for i in 1_u32..=30 {
        let uid = i64::from(i) * 100;
        let _ = login_and_join(
            &mut mgr,
            uid,
            &format!("Burst{i}"),
            i,
            12,
            1_000 + i64::from(i),
        )?;
    }

    let snap = mgr.snapshot();
    assert_eq!(snap.online_players, 30);
    assert_eq!(snap.active_sessions, 5);
    let mut seen_uids = BTreeSet::new();
    for session in &snap.sessions {
        assert_eq!(session.player_count, 6);
        assert_eq!(session.max_players, 6);
        let slots: BTreeSet<usize> = session.players.iter().map(|p| p.slot).collect();
        assert_eq!(slots.len(), 6);
        for p in &session.players {
            assert!(seen_uids.insert(p.uid), "duplicate uid {}", p.uid);
        }
    }
    assert_eq!(seen_uids.len(), 30);

    // Disconnect half the players (all even indices); verify remaining count & session integrity.
    for i in (2_u32..=30).step_by(2) {
        mgr.disconnect_player(i64::from(i) * 100, 2_000)?;
    }
    let after = mgr.snapshot();
    assert_eq!(after.online_players, 15);
    let total_seated: usize = after.sessions.iter().map(|s| s.player_count).sum();
    assert_eq!(total_seated, 15);
    for session in &after.sessions {
        assert!((1..=6).contains(&session.player_count));
    }
    Ok(())
}
