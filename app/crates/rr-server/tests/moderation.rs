//! Integration tests for server moderation: clean player kick (`4/40` `PlayerKicked`),
//! encrypted persistent banlist keyed by EA Account ID (DPAPI + `ChaCha20-Poly1305`),
//! `PersonaId` alias blocking, unban, tamper rejection, and live `Blaze` + `iroh` disconnection.

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rr_core::AppPaths;
use rr_network::{IrohNode, IrohNodeConfig};
use rr_protocol::blaze::common::IpPairAddr;
use rr_protocol::blaze::{
    BlazeSessionState, CMD_AUTH_LIST_USER_ENTITLEMENTS2, CMD_AUTH_ORIGIN_LOGIN,
    COMP_AUTHENTICATION, DEFAULT_PLAYER_EMAIL,
};
use rr_protocol::fire2::{Fire2Frame, Fire2MessageType};
use rr_protocol::gamemanager::{
    CMD_ADVANCE_GAME_STATE, CMD_START_MATCHMAKING, COMP_GAME_MANAGER, GameState, NOTIFY_GAME_SETUP,
    NOTIFY_HOST_MIGRATION_START, NOTIFY_PLAYER_REMOVED, PlayerRemovedReason,
};
use rr_protocol::tdf::{
    TdfField, TdfListItem, TdfValue, TdfWireType, decode_tdf, encode_tdf, find_field, tdf_tag,
};
use rr_protocol::tls::{VER_TLS11, connect_tls11_rc4_client};
use rr_server::{
    AdmissionDecision, BanList, GameServerConfig, GameServerHandle, IROH_CLOSE_CODE_BANNED,
    IROH_CLOSE_CODE_KICKED, LobbyConfig, LobbyManager, ModerationEvent, PeerRouteMode,
    PlayerPeerMetadata, ServerError,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> TestResult<PathBuf> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rivals-revive-mod-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_session(uid: i64, name: &str, persona_id: Option<i64>, octet: u8) -> BlazeSessionState {
    let mut s = BlazeSessionState::new(Ipv4Addr::new(192, 0, 2, octet));
    s.uid = Some(uid);
    s.persona = Some(name.to_owned());
    s.persona_id = persona_id;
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

fn entitlements_frame(seq: u16, buid: i64) -> TestResult<Fire2Frame> {
    let payload = encode_tdf(&[TdfField::int(tdf_tag(b"BUID"), buid)])?;
    Ok(Fire2Frame::request(
        COMP_AUTHENTICATION,
        CMD_AUTH_LIST_USER_ENTITLEMENTS2,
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

fn decode_removed_reason(frame: &Fire2Frame) -> TestResult<i64> {
    let fields = decode_tdf(&frame.payload)?;
    match find_field(&fields, tdf_tag(b"REAS")) {
        Some(TdfValue::Int(v)) => Ok(*v),
        _ => Err("missing REAS in NotifyPlayerRemoved".into()),
    }
}

#[test]
fn kick_emits_player_kicked_4_40_triggers_host_migration_and_allows_rejoin() -> TestResult {
    let mut mgr = LobbyManager::new(LobbyConfig::default(), None)?;
    let mut mod_rx = mgr.subscribe_moderation_events();

    let mut s1 = make_session(100, "HostRacer", Some(1001), 1);
    let (tx1, _rx1) = mpsc::unbounded_channel();
    let (host_disc_tx, host_closed) = watch::channel(false);
    mgr.handle_blaze_frame_with_disconnect(
        &mut s1,
        &login_frame(1, "h1")?,
        Some(&tx1),
        Some(&host_disc_tx),
        1_000,
    )?;
    let addr1 = s1.addr;
    let out1 = mgr.handle_blaze_frame_with_disconnect(
        &mut s1,
        &mm_frame(2, "HostRacer", addr1)?,
        Some(&tx1),
        Some(&host_disc_tx),
        1_000,
    )?;
    let gid = extract_setup_gid(&out1.direct_notifications)?;
    mgr.handle_blaze_frame(&mut s1, &advance_in_game(3, gid)?, Some(&tx1), 1_000)?;

    let mut s2 = make_session(200, "GuestRacer", Some(2002), 2);
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let (dtx2, _drx2) = watch::channel(false);
    mgr.handle_blaze_frame_with_disconnect(
        &mut s2,
        &login_frame(1, "g1")?,
        Some(&tx2),
        Some(&dtx2),
        1_001,
    )?;
    let addr2 = s2.addr;
    mgr.handle_blaze_frame_with_disconnect(
        &mut s2,
        &mm_frame(2, "GuestRacer", addr2)?,
        Some(&tx2),
        Some(&dtx2),
        1_001,
    )?;
    while rx2.try_recv().is_ok() {}

    // Kick the session host (100) -> signals disconnect, triggers migration, emits 4/40 PlayerKicked.
    let res = mgr.kick_player(100, Some("AFK".to_owned()), 1_010)?;
    assert_eq!(res.kicked_uid, Some(100));
    assert!(
        *host_closed.borrow(),
        "kick must trigger forced disconnect watch signal"
    );
    assert_eq!(res.migrations_started, vec![gid]);
    let f1 = rx2.try_recv()?;
    let f2 = rx2.try_recv()?;
    assert_eq!(f1.command, NOTIFY_HOST_MIGRATION_START);
    assert_eq!(f2.command, NOTIFY_PLAYER_REMOVED);
    assert_eq!(
        decode_removed_reason(&f2)?,
        PlayerRemovedReason::PlayerKicked.as_i64()
    );
    assert!(matches!(
        mod_rx.try_recv()?,
        ModerationEvent::PlayerKicked { uid: 100, .. }
    ));

    // A kicked (not banned) player is allowed to reconnect cleanly.
    let mut s1_rejoin = make_session(100, "HostRacer", Some(1001), 10);
    let reply = mgr.handle_blaze_frame(&mut s1_rejoin, &login_frame(1, "h2")?, None, 1_020)?;
    assert!(reply.reply.is_some());
    assert_eq!(mgr.online_count(), 2);
    Ok(())
}

#[test]
fn ban_by_ea_id_persists_encrypted_and_blocks_reconnect_with_new_endpoint_nick_or_persona()
-> TestResult {
    let dir = unique_temp_dir("ban-persist")?;
    let paths = AppPaths::from_root(&dir);
    let ea_id = "100999888777";
    let persona_id = 5_555_444_i64;

    {
        let mut mgr = LobbyManager::with_app_paths(LobbyConfig::default(), &paths)?;
        let mut sess = make_session(300, "Troublemaker", Some(persona_id), 3);
        let (tx, _rx) = mpsc::unbounded_channel();
        let (dtx, drx) = watch::channel(false);
        mgr.handle_blaze_frame_with_disconnect(
            &mut sess,
            &login_frame(1, "tok")?,
            Some(&tx),
            Some(&dtx),
            2_000,
        )?;
        mgr.update_peer_metadata(
            300,
            PlayerPeerMetadata {
                ea_account_id: Some(ea_id.to_owned()),
                iroh_endpoint_id: Some("a".repeat(64)),
                route_mode: PeerRouteMode::DirectP2p,
                peer_slot: Some(7),
            },
        );

        let res = mgr.ban_player(300, None, Some("Ramming".to_owned()), 2_010)?;
        assert_eq!(res.kicked_uid, Some(300));
        assert_eq!(res.peer_slot, Some(7));
        assert!(*drx.borrow(), "ban must trigger forced disconnect signal");
        assert_eq!(mgr.online_count(), 0);

        // Verify banlist.enc exists and never exposes EA ID or reason in plaintext.
        let ban_path = mgr.banlist_path().ok_or("missing banlist path")?;
        assert!(ban_path.exists());
        let raw_bytes = fs::read(ban_path)?;
        let raw_lossy = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_lossy.contains(ea_id));
        assert!(!raw_lossy.contains("Ramming"));
        assert!(!raw_lossy.contains("Troublemaker"));
    }

    // Reopen fresh LobbyManager (simulating server restart) and verify persistence & blocking.
    let mut restarted = LobbyManager::with_app_paths(LobbyConfig::default(), &paths)?;
    assert_eq!(restarted.list_bans().len(), 1);
    assert!(matches!(
        restarted.check_client_admission(Some(ea_id), None, 2_050),
        AdmissionDecision::Banned { .. }
    ));

    // Reconnect attempt with brand-new UID, new nickname, and new iroh endpoint, same EA ID.
    let mut alt_nick = make_session(999, "TotallyNewNick", Some(9_999_999), 99);
    assert!(matches!(
        restarted.enforce_client_admission(Some(ea_id), alt_nick.persona_id, 2_051),
        Err(ServerError::PlayerBanned { .. })
    ));
    restarted.update_peer_metadata(
        999,
        PlayerPeerMetadata {
            ea_account_id: Some(ea_id.to_owned()),
            iroh_endpoint_id: Some("b".repeat(64)),
            route_mode: PeerRouteMode::DerpRelay,
            peer_slot: Some(9),
        },
    );

    // Reconnect attempt with matching PersonaId reported via listUserEntitlements2 (1/29).
    alt_nick.persona_id = None;
    restarted.handle_blaze_frame(&mut alt_nick, &login_frame(1, "tok2")?, None, 2_052)?;
    let ent_err = restarted
        .handle_blaze_frame(
            &mut alt_nick,
            &entitlements_frame(2, persona_id)?,
            None,
            2_053,
        )
        .err()
        .ok_or("expected banned error on matching PersonaId")?;
    assert!(matches!(ent_err, ServerError::PlayerBanned { .. }));
    assert!(ent_err.is_user_fixable());
    assert_eq!(restarted.online_count(), 0);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn unban_removes_record_persists_across_restart_and_restores_access() -> TestResult {
    let dir = unique_temp_dir("unban")?;
    let paths = AppPaths::from_root(&dir);
    let ea_id = "EA-UNBAN-42";

    {
        let mut mgr = LobbyManager::with_app_paths(LobbyConfig::default(), &paths)?;
        mgr.ban_ea_account(
            ea_id.to_owned(),
            vec![424_242],
            "TempBanned".to_owned(),
            Some("Cooldown".to_owned()),
            3_000,
        )?;
        assert_eq!(mgr.list_bans().len(), 1);
        let removed = mgr.unban_ea_account("  ea-unban-42  ", 3_010)?;
        assert!(removed.is_some());
        assert_eq!(mgr.list_bans().len(), 0);
        assert!(mgr.unban_ea_account(ea_id, 3_011)?.is_none());
    }

    let mut reloaded = LobbyManager::with_app_paths(LobbyConfig::default(), &paths)?;
    assert_eq!(reloaded.list_bans(), []);
    assert_eq!(
        reloaded.check_client_admission(Some(ea_id), Some(424_242), 3_020),
        AdmissionDecision::Allowed
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn tampered_banlist_is_rejected_and_never_silently_cleared() -> TestResult {
    let dir = unique_temp_dir("tamper")?;
    let paths = AppPaths::from_root(&dir);
    let mut mgr = LobbyManager::with_app_paths(LobbyConfig::default(), &paths)?;
    mgr.ban_ea_account(
        "EA-SAFE-1".to_owned(),
        vec![],
        "Safe".to_owned(),
        None,
        4_000,
    )?;
    let path = mgr
        .banlist_path()
        .ok_or("missing banlist path")?
        .to_path_buf();
    drop(mgr);

    let mut bytes = fs::read(&path)?;
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(&path, &bytes)?;

    let err = BanList::open(&paths)
        .err()
        .ok_or("expected tamper decryption error")?;
    assert!(err.to_string().contains("integrity") || err.to_string().contains("refusing"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn live_kick_and_ban_close_both_blaze_tls_and_iroh_connections_immediately() -> TestResult {
    let dir = unique_temp_dir("live-mod")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(dir.clone())).await?;
    let blaze_addr = server.bound_addrs().blaze_tcp;

    // 1. Connect real iroh peer and real TLS 1.1 RC4 Blaze client.
    let client_iroh = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let client_conn = client_iroh
        .connect_addr(server.iroh_node().endpoint_addr())
        .await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.mesh().peer_count().await, 1);

    let tcp = TcpStream::connect(blaze_addr).await?;
    let (mut tls, _) = connect_tls11_rc4_client(tcp, VER_TLS11).await?;
    tls.write_app_data(&login_frame(1, "mod-target")?.encode()?)
        .await?;
    let reply = tokio::time::timeout(Duration::from_secs(2), tls.read_app_data())
        .await??
        .ok_or("expected login reply")?;
    let (frame, _) = Fire2Frame::try_decode_prefix(&reply)?.ok_or("incomplete login reply")?;
    assert_eq!(frame.msg_type, Fire2MessageType::Reply);

    let uid = server
        .lobby()
        .lock()
        .await
        .snapshot()
        .players
        .first()
        .map(|p| p.uid)
        .ok_or("missing online player")?;
    server.lobby().lock().await.update_peer_metadata(
        uid,
        PlayerPeerMetadata {
            ea_account_id: Some("EA-LIVE-BAN".to_owned()),
            iroh_endpoint_id: Some(client_iroh.endpoint_info().endpoint_id),
            route_mode: PeerRouteMode::LocalLoopback,
            peer_slot: Some(1),
        },
    );

    // Kick closes both Blaze TLS and iroh QUIC with code 4001.
    let kick_res = server
        .kick_player(uid, Some("Test kick".to_owned()))
        .await?;
    assert_eq!(kick_res.kicked_uid, Some(uid));
    let closed_reason = tokio::time::timeout(Duration::from_secs(2), client_conn.closed()).await?;
    assert!(
        closed_reason
            .to_string()
            .contains(&IROH_CLOSE_CODE_KICKED.to_string()),
        "unexpected kick close reason: {closed_reason}"
    );
    // Drain any pre-kick queued login notification frames until the closed TLS stream hits EOF.
    let closed_eof = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match tls.read_app_data().await {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return true,
            }
        }
    })
    .await?;
    assert!(closed_eof, "expected Blaze TLS close");
    assert_eq!(server.mesh().peer_count().await, 0);

    // 2. Reconnect & ban closes iroh QUIC with code 4003 and persists ban.
    let client_conn2 = client_iroh
        .connect_addr(server.iroh_node().endpoint_addr())
        .await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let tcp2 = TcpStream::connect(blaze_addr).await?;
    let (mut tls2, _) = connect_tls11_rc4_client(tcp2, VER_TLS11).await?;
    tls2.write_app_data(&login_frame(1, "mod-target-2")?.encode()?)
        .await?;
    let _ = tokio::time::timeout(Duration::from_secs(2), tls2.read_app_data()).await??;
    let uid2 = server
        .lobby()
        .lock()
        .await
        .snapshot()
        .players
        .first()
        .map(|p| p.uid)
        .ok_or("missing online player 2")?;
    server.lobby().lock().await.update_peer_metadata(
        uid2,
        PlayerPeerMetadata {
            ea_account_id: Some("EA-LIVE-BAN".to_owned()),
            iroh_endpoint_id: Some(client_iroh.endpoint_info().endpoint_id),
            route_mode: PeerRouteMode::LocalLoopback,
            peer_slot: Some(2),
        },
    );

    server
        .ban_player(uid2, None, Some("Test ban".to_owned()))
        .await?;
    let ban_closed = tokio::time::timeout(Duration::from_secs(2), client_conn2.closed()).await?;
    assert!(
        ban_closed
            .to_string()
            .contains(&IROH_CLOSE_CODE_BANNED.to_string()),
        "unexpected ban close reason: {ban_closed}"
    );
    assert_eq!(server.list_bans().await.len(), 1);

    client_iroh.close().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
