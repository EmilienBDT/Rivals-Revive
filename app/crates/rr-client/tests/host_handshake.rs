//! End-to-end integration tests between [`rr_client::ConnectedHostSession`] and a live
//! [`rr_server::GameServerHandle`] over encrypted loopback `iroh` connections.

use std::error::Error;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_api_types::{ApiError, ApiErrorCode, WireSessionPreference};
use rr_client::{
    ClientConnectionState, ClientError, ClientIdentity, ConnectedHostSession, HostConnectConfig,
    WorkerClient, WorkerClientConfig,
};
use rr_network::{BridgePorts, IrohNode, IrohNodeConfig};
use rr_protocol::blaze::common::IpPairAddr;
use rr_protocol::blaze::{BlazeSessionState, CMD_AUTH_ORIGIN_LOGIN, COMP_AUTHENTICATION};
use rr_protocol::fire2::Fire2Frame;
use rr_protocol::gamemanager::{
    CMD_ADVANCE_GAME_STATE, CMD_CREATE_GAME, COMP_GAME_MANAGER, GameState, SessionJoinPreference,
};
use rr_protocol::tdf::{TdfField, TdfValue, TdfWireType, encode_tdf, tdf_tag};
use rr_server::{GameServerConfig, GameServerHandle, ModerationEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-client-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn minimal_jpeg() -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0xFF, 0xD9,
    ]
}

fn login_frame(seq: u16, token: &str) -> Result<Fire2Frame, Box<dyn Error>> {
    let payload = encode_tdf(&[TdfField::string(tdf_tag(b"AUTH"), token)])?;
    Ok(Fire2Frame::request(
        COMP_AUTHENTICATION,
        CMD_AUTH_ORIGIN_LOGIN,
        seq,
        payload,
    ))
}

fn create_game_frame(
    seq: u16,
    name: &str,
    membership: &str,
    pmax: i64,
    addr: IpPairAddr,
) -> Result<Fire2Frame, Box<dyn Error>> {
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
        TdfField::list_int(tdf_tag(b"PCAP"), [pmax]),
        TdfField::int(tdf_tag(b"PMAX"), pmax),
        TdfField::int(tdf_tag(b"PRES"), 1),
        TdfField::list_int(tdf_tag(b"TIDS"), [65_535]),
        TdfField::int(tdf_tag(b"VOIP"), 0),
        TdfField::string(tdf_tag(b"VSTR"), "1.0.0"),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_CREATE_GAME,
        seq,
        payload,
    ))
}

async fn login_player(
    server: &GameServerHandle,
    persona: &str,
    seq: u16,
) -> Result<(i64, BlazeSessionState), Box<dyn Error>> {
    let mut sess = BlazeSessionState::new(Ipv4Addr::LOCALHOST);
    sess.persona = Some(persona.to_owned());
    let frame = login_frame(seq, &format!("tok-{persona}"))?;
    let _ = server
        .lobby()
        .lock()
        .await
        .handle_blaze_frame(&mut sess, &frame, None, 1000)?;
    let uid = sess.uid.ok_or("missing uid after login")?;
    Ok((uid, sess))
}

#[tokio::test]
async fn client_handshake_transfers_identity_avatar_dlcs_and_starts_clean_bridge() -> TestResult {
    let tmp = TempDir::new("handshake-ok")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(tmp.0.clone())).await?;
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let (state_tx, state_rx) = watch::channel(ClientConnectionState::default());

    let avatar = minimal_jpeg();
    let identity = ClientIdentity {
        ea_account_id: Some("EA_RACER_42".to_owned()),
        persona_id: Some(42_001),
        display_name: "Émilien Rivals".to_owned(),
        avatar_bytes: Some(avatar.clone()),
        installed_dlcs: vec!["NFS14_COMPLETE".to_owned(), "NFS14_COP_PACK".to_owned()],
    };

    let session = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &identity,
        HostConnectConfig {
            bridge_ports: BridgePorts::ephemeral(),
            ..HostConnectConfig::default()
        },
        Some(state_tx),
    )
    .await?;

    let state = state_rx.borrow().clone();
    assert!(matches!(
        state,
        ClientConnectionState::Connected {
            avatar_accepted: true,
            max_players: 0,
            ..
        }
    ));

    {
        let lobby_arc = server.lobby();
        let lobby = lobby_arc.lock().await;
        assert_eq!(lobby.bytevault().picture(42_001), Some(avatar.as_slice()));
        let profile = lobby
            .known_profiles()
            .get(&42_001)
            .ok_or("missing persisted profile after handshake")?;
        assert_eq!(profile.ea_account_id.as_deref(), Some("EA_RACER_42"));
        assert_eq!(profile.display_name, "Emilien Rivals");
        assert_eq!(profile.dlc_count, 2);
    }

    let bound = session
        .bound_bridge_addrs()
        .ok_or("expected active loopback bridge addresses")?;
    session.disconnect().await;
    assert_eq!(*state_rx.borrow(), ClientConnectionState::Disconnected);

    // Every socket released by shutdown must re-bind immediately.
    drop(
        TcpListener::bind(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            bound.redirector_tcp.port(),
        ))
        .await?,
    );
    drop(
        TcpListener::bind(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            bound.blaze_tcp.port(),
        ))
        .await?,
    );
    drop(
        TcpListener::bind(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            bound.qos_http_tcp.port(),
        ))
        .await?,
    );
    drop(
        UdpSocket::bind(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            bound.qos_udp_primary.port(),
        ))
        .await?,
    );
    drop(
        UdpSocket::bind(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            bound.qos_udp_secondary.port(),
        ))
        .await?,
    );
    drop(
        UdpSocket::bind(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            bound.gameplay_udp.port(),
        ))
        .await?,
    );

    client_node.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn banned_ea_account_is_rejected_with_blocked_state() -> TestResult {
    let tmp = TempDir::new("handshake-ban")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(tmp.0.clone())).await?;
    let _ = server
        .ban_ea_account(
            "EA_BANNED_77".to_owned(),
            vec![],
            "Cheater".to_owned(),
            Some("speedhack".to_owned()),
        )
        .await?;

    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let (state_tx, state_rx) = watch::channel(ClientConnectionState::default());
    let identity = ClientIdentity {
        ea_account_id: Some("ea_banned_77".to_owned()),
        persona_id: Some(77_001),
        display_name: "Cheater".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };

    let res = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &identity,
        HostConnectConfig {
            start_loopback_bridge: false,
            ..HostConnectConfig::default()
        },
        Some(state_tx),
    )
    .await;

    assert!(matches!(
        res,
        Err(ClientError::Banned {
            ref ea_account_id,
            reason: Some(ref r),
        }) if ea_account_id == "EA_BANNED_77" && r == "speedhack"
    ));
    assert!(matches!(
        *state_rx.borrow(),
        ClientConnectionState::Blocked { .. }
    ));

    let history = server.lobby().lock().await.moderation_history();
    assert!(history.iter().any(|ev| matches!(
        ev,
        ModerationEvent::BannedConnectionRejected { matched_ea_id, .. }
        if matched_ea_id == "EA_BANNED_77"
    )));

    client_node.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn server_full_rejects_handshake_with_server_full_state() -> TestResult {
    let tmp = TempDir::new("handshake-full")?;
    let mut cfg = GameServerConfig::local_test(tmp.0.clone());
    cfg.max_players = 1;
    let server = GameServerHandle::start(cfg).await?;
    let mut sess = BlazeSessionState::new(Ipv4Addr::LOCALHOST);
    sess.uid = Some(1001);
    sess.persona = Some("FirstPlayer".to_owned());
    let frame = login_frame(1, "tok-FirstPlayer")?;
    let _ = server
        .lobby()
        .lock()
        .await
        .handle_blaze_frame(&mut sess, &frame, None, 1000)?;

    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let (state_tx, state_rx) = watch::channel(ClientConnectionState::default());
    let identity = ClientIdentity {
        ea_account_id: Some("EA_SECOND".to_owned()),
        persona_id: Some(90_002),
        display_name: "SecondPlayer".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };

    let res = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Full Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &identity,
        HostConnectConfig {
            start_loopback_bridge: false,
            ..HostConnectConfig::default()
        },
        Some(state_tx),
    )
    .await;

    assert!(matches!(
        res,
        Err(ClientError::ServerFull { current: 1, max: 1 })
    ));
    assert_eq!(
        *state_rx.borrow(),
        ClientConnectionState::ServerFull { current: 1, max: 1 }
    );

    client_node.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn in_app_session_browser_lists_public_sessions_and_routes_join_preference() -> TestResult {
    let tmp = TempDir::new("session-browser")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(tmp.0.clone())).await?;
    let (_uid1, sess1) = login_player(&server, "HostOne", 1).await?;
    let (_uid2, sess2) = login_player(&server, "HostTwo", 2).await?;

    // Create 1 public session and 1 private session.
    let pub_frame = create_game_frame(3, "Public Redview", "Public", 6, sess1.addr)?;
    let priv_frame = create_game_frame(4, "Private Friends", "Private", 6, sess2.addr)?;

    let gid_pub = {
        let lobby_arc = server.lobby();
        let mut lobby = lobby_arc.lock().await;
        let _ = lobby.handle_blaze_frame(&mut sess1.clone(), &pub_frame, None, 1001)?;
        let _ = lobby.handle_blaze_frame(&mut sess2.clone(), &priv_frame, None, 1002)?;
        let pubs = lobby.list_public_sessions();
        assert_eq!(pubs.len(), 1);
        let gid = pubs[0].gid;
        let adv_payload = encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid),
            TdfField::int(tdf_tag(b"GSTA"), GameState::InGame.as_i64()),
        ])?;
        let adv_frame =
            Fire2Frame::request(COMP_GAME_MANAGER, CMD_ADVANCE_GAME_STATE, 5, adv_payload);
        let _ = lobby.handle_blaze_frame(&mut sess1.clone(), &adv_frame, None, 1003)?;
        gid
    };

    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let identity = ClientIdentity {
        ea_account_id: Some("EA_BROWSER".to_owned()),
        persona_id: Some(55_003),
        display_name: "BrowserUser".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };

    let session = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &identity,
        HostConnectConfig {
            start_loopback_bridge: false,
            ..HostConnectConfig::default()
        },
        None,
    )
    .await?;

    let listed = session.refresh_sessions().await?;
    assert_eq!(listed.len(), 2);
    let listed_pub = listed
        .iter()
        .find(|s| s.is_public)
        .ok_or("expected public session in browser")?;
    let listed_priv = listed
        .iter()
        .find(|s| !s.is_public)
        .ok_or("expected private session in browser")?;
    assert_eq!(listed_pub.gid, gid_pub);
    assert_eq!(listed_pub.name, "Public Redview");
    assert_eq!(listed_pub.player_count, 1);
    assert_eq!(listed_pub.max_players, 6);
    assert!(listed_pub.joinable);
    assert_eq!(listed_priv.name, "Private Friends");
    assert!(!listed_priv.is_public);
    assert_eq!(listed_priv.player_count, 1);
    assert_eq!(listed_priv.max_players, 6);

    let ack_join = session
        .set_join_preference(WireSessionPreference::JoinSession { gid: gid_pub })
        .await?;
    assert_eq!(
        ack_join,
        WireSessionPreference::JoinSession { gid: gid_pub }
    );
    assert_eq!(
        server.lobby().lock().await.peek_join_preference(55_003),
        SessionJoinPreference::JoinSession(gid_pub)
    );

    let priv_err = session
        .set_join_preference(WireSessionPreference::CreateNewPrivate)
        .await;
    assert!(priv_err.is_err());

    let ack_priv = session
        .set_join_preference_with_options(
            WireSessionPreference::CreateNewPrivate,
            Some("Club Night".to_owned()),
            Some("secret-pass".to_owned()),
        )
        .await?;
    assert_eq!(ack_priv, WireSessionPreference::CreateNewPrivate);
    assert_eq!(
        server.lobby().lock().await.peek_join_preference(55_003),
        SessionJoinPreference::CreateNewPrivate
    );

    session.disconnect().await;
    client_node.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn connect_private_maps_invalid_password_to_state_channel() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mock_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = serde_json::to_string(&ApiError::new(
                ApiErrorCode::InvalidPassword,
                "wrong password",
            ))
            .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let worker = WorkerClient::new(&WorkerClientConfig::local_test(format!("http://{addr}")))?;
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let (state_tx, state_rx) = watch::channel(ClientConnectionState::default());
    let identity = ClientIdentity {
        ea_account_id: Some("EA_PRIV".to_owned()),
        persona_id: Some(66_001),
        display_name: "PrivateTester".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };

    let res = ConnectedHostSession::connect_private(
        &worker,
        &client_node,
        "Friends Room",
        "bad-pass",
        &identity,
        HostConnectConfig {
            start_loopback_bridge: false,
            ..HostConnectConfig::default()
        },
        Some(state_tx),
    )
    .await;

    assert!(matches!(res, Err(ClientError::InvalidPassword)));
    assert_eq!(*state_rx.borrow(), ClientConnectionState::InvalidPassword);

    mock_task.abort();
    client_node.close().await;
    Ok(())
}

async fn assert_host_avatar_cleared(
    server: &GameServerHandle,
    uid: i64,
    disk_avatar_path: &std::path::Path,
) -> TestResult {
    let lobby_arc = server.lobby();
    let lobby = lobby_arc.lock().await;
    assert_eq!(lobby.bytevault().picture(uid), None);
    assert!(!disk_avatar_path.exists());
    let profile = lobby
        .known_profiles()
        .get(&uid)
        .ok_or("missing known profile after avatar removal")?;
    assert_eq!(profile.avatar_sha256, None);
    Ok(())
}

#[tokio::test]
async fn avatar_lifecycle_add_replace_and_remove_propagates_to_host() -> TestResult {
    let tmp = TempDir::new("avatar-lifecycle")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(tmp.0.clone())).await?;
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let (state_tx, state_rx) = watch::channel(ClientConnectionState::default());

    let mut avatar_one = minimal_jpeg();
    avatar_one.extend_from_slice(&[0x00, 0x01]);
    let mut avatar_two = minimal_jpeg();
    avatar_two.extend_from_slice(&[0x02, 0x03, 0x04]);
    let uid = 88_001_i64;
    let disk_avatar_path = tmp
        .0
        .join("data")
        .join("lobby")
        .join("avatars")
        .join(format!("{uid}.jpg"));
    let connect_cfg = HostConnectConfig {
        start_loopback_bridge: false,
        ..HostConnectConfig::default()
    };

    let identity = ClientIdentity {
        ea_account_id: Some("EA_AVATAR_TEST".to_owned()),
        persona_id: Some(uid),
        display_name: "AvatarTester".to_owned(),
        avatar_bytes: Some(avatar_one.clone()),
        installed_dlcs: vec![],
    };

    let session = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &identity,
        connect_cfg,
        Some(state_tx),
    )
    .await?;

    // 1. Initial avatar uploaded during handshake, then replaced live over ControlRpc.
    assert!(matches!(
        *state_rx.borrow(),
        ClientConnectionState::Connected {
            avatar_accepted: true,
            ..
        }
    ));
    assert_eq!(
        server.lobby().lock().await.bytevault().picture(uid),
        Some(avatar_one.as_slice())
    );
    assert!(disk_avatar_path.exists());
    assert!(session.update_avatar(Some(&avatar_two)).await?);
    assert_eq!(
        server.lobby().lock().await.bytevault().picture(uid),
        Some(avatar_two.as_slice())
    );

    // 2. Remove avatar live over ControlRpc.
    session.remove_avatar().await?;
    assert!(matches!(
        *state_rx.borrow(),
        ClientConnectionState::Connected {
            avatar_accepted: false,
            ..
        }
    ));
    assert_host_avatar_cleared(&server, uid, &disk_avatar_path).await?;

    // 3. Re-upload, disconnect, then reconnect with avatar_bytes: None -> host clears stale avatar.
    assert!(session.update_avatar(Some(&avatar_one)).await?);
    assert!(disk_avatar_path.exists());
    session.disconnect().await;

    let cleared_identity = ClientIdentity {
        avatar_bytes: None,
        ..identity
    };
    let session2 = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &cleared_identity,
        connect_cfg,
        None,
    )
    .await?;
    assert_host_avatar_cleared(&server, uid, &disk_avatar_path).await?;

    session2.disconnect().await;
    client_node.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn server_accept_loop_survives_aborted_incoming_handshakes() -> TestResult {
    let tmp = TempDir::new("accept-resilience")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(tmp.0.clone())).await?;

    // Send a handshake using the wrong ALPN so the server-side accept fails.
    let bad_node = IrohNode::bind(IrohNodeConfig {
        alpn: b"invalid-alpn/99".to_vec(),
        ..IrohNodeConfig::local_loopback()
    })
    .await?;
    let bad_res = bad_node
        .connect_addr(server.iroh_node().endpoint_addr())
        .await;
    assert!(bad_res.is_err());
    bad_node.close().await;

    // The server must keep accepting valid clients without exiting its accept loop.
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let identity = ClientIdentity {
        ea_account_id: Some("EA_SURVIVOR".to_owned()),
        persona_id: Some(91_001),
        display_name: "Survivor".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };
    let session = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &identity,
        HostConnectConfig {
            start_loopback_bridge: false,
            ..HostConnectConfig::default()
        },
        None,
    )
    .await?;

    let (online, _max, players, _sessions) = session.refresh_lobby_snapshot().await?;
    assert_eq!(online, 1);
    assert_eq!(players.len(), 1);
    assert_eq!(players[0].display_name, "Survivor");
    assert!(!players[0].in_game);

    session.disconnect().await;
    client_node.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn lobby_presence_transitions_to_in_game_without_double_count() -> TestResult {
    let tmp = TempDir::new("presence-transition")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(tmp.0.clone())).await?;
    let client_node = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;

    // Intentionally omit persona_id to verify peer_slot attribution end-to-end.
    let identity = ClientIdentity {
        ea_account_id: Some("EA_EBONIGHT".to_owned()),
        persona_id: None,
        display_name: "EBONIGHTfr".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec!["NFS14_COMPLETE".to_owned()],
    };
    let session = ConnectedHostSession::connect_to_addr(
        &client_node,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &identity,
        HostConnectConfig {
            bridge_ports: BridgePorts::ephemeral(),
            ..HostConnectConfig::default()
        },
        None,
    )
    .await?;

    assert!(matches!(
        session.state(),
        ClientConnectionState::Connected {
            online_players: 1,
            ref players,
            ..
        } if players.len() == 1 && players[0].display_name == "EBONIGHTfr" && !players[0].in_game
    ));

    let (online_lobby, _max, players_lobby, _sess) = session.refresh_lobby_snapshot().await?;
    assert_eq!(online_lobby, 1);
    assert_eq!(players_lobby.len(), 1);
    assert_eq!(players_lobby[0].display_name, "EBONIGHTfr");
    assert!(!players_lobby[0].in_game);
    assert_eq!(players_lobby[0].session_gid, None);

    // Connect a TLS 1.1 RC4 Blaze client through ClientLoopbackBridge -> iroh -> rr-server.
    let bound = session
        .bound_bridge_addrs()
        .ok_or("missing bridge addresses")?;
    let tcp = tokio::net::TcpStream::connect(bound.blaze_tcp).await?;
    let (mut tls, _server_cert_der) =
        rr_protocol::tls::connect_tls11_rc4_client(tcp, rr_protocol::tls::VER_SSL30).await?;

    let login = login_frame(1, "tok-ebonight")?.encode()?;
    tls.write_app_data(&login).await?;
    let _ = tls.read_app_data().await?;

    // Wait briefly for the server loop to process login + triad + attribution.
    let (online_game, _max, players_game, _sess) = session.refresh_lobby_snapshot().await?;
    assert_eq!(online_game, 1, "must not double-count lobby + Blaze player");
    assert_eq!(players_game.len(), 1);
    assert_eq!(players_game[0].display_name, "EBONIGHTfr");
    assert!(players_game[0].in_game);

    // Create a public session over the bridged Blaze socket and confirm it appears.
    let create = create_game_frame(2, "Redview Live", "Public", 6, IpPairAddr::default())?.encode()?;
    tls.write_app_data(&create).await?;
    let _ = tls.read_app_data().await?;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let (online_sess, _max, players_sess, sessions) = session.refresh_lobby_snapshot().await?;
    assert_eq!(online_sess, 1);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].host_name, "EBONIGHTfr");
    assert_eq!(players_sess[0].session_gid, Some(sessions[0].gid));

    drop(tls);
    session.disconnect().await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(server.lobby().lock().await.online_count(), 0);

    client_node.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn private_session_password_auto_generates_enforces_and_transfers_on_host_migration()
-> TestResult {
    let tmp = TempDir::new("private-pw-migration")?;
    let server = GameServerHandle::start(GameServerConfig::local_test(tmp.0.clone())).await?;
    let host_cfg = HostConnectConfig {
        bridge_ports: BridgePorts::ephemeral(),
        ..HostConnectConfig::default()
    };

    let node_a = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let node_b = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;
    let node_c = IrohNode::bind(IrohNodeConfig::local_loopback()).await?;

    let id_a = ClientIdentity {
        ea_account_id: Some("EA_A".to_owned()),
        persona_id: Some(71_001),
        display_name: "AliceHost".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };
    let id_b = ClientIdentity {
        ea_account_id: Some("EA_B".to_owned()),
        persona_id: Some(71_002),
        display_name: "BobNextHost".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };
    let id_c = ClientIdentity {
        ea_account_id: Some("EA_C".to_owned()),
        persona_id: Some(71_003),
        display_name: "CarolGuest".to_owned(),
        avatar_bytes: None,
        installed_dlcs: vec![],
    };

    let sess_a = ConnectedHostSession::connect_to_addr(
        &node_a,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &id_a,
        host_cfg,
        None,
    )
    .await?;
    let sess_b = ConnectedHostSession::connect_to_addr(
        &node_b,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &id_b,
        host_cfg,
        None,
    )
    .await?;
    let sess_c = ConnectedHostSession::connect_to_addr(
        &node_c,
        "Test Server".to_owned(),
        server.endpoint_info(),
        server.iroh_node().endpoint_addr(),
        &id_c,
        host_cfg,
        None,
    )
    .await?;

    // Alice opens a Blaze TLS connection and creates an in-game Private session without a password.
    let bound_a = sess_a.bound_bridge_addrs().ok_or("missing bridge A")?;
    let tcp_a = tokio::net::TcpStream::connect(bound_a.blaze_tcp).await?;
    let (mut tls_a, _) =
        rr_protocol::tls::connect_tls11_rc4_client(tcp_a, rr_protocol::tls::VER_SSL30).await?;
    tls_a
        .write_app_data(&login_frame(1, "tok-alice")?.encode()?)
        .await?;
    let _ = tls_a.read_app_data().await?;
    tls_a
        .write_app_data(
            &create_game_frame(2, "Alice Private", "Private", 6, IpPairAddr::default())?.encode()?,
        )
        .await?;
    let _ = tls_a.read_app_data().await?;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    // Alice (host) receives the auto-generated password; Bob (non-host) receives None.
    let list_a = sess_a.refresh_sessions().await?;
    assert_eq!(list_a.len(), 1);
    let gid = list_a[0].gid;
    let initial_pw = list_a[0]
        .host_password
        .clone()
        .ok_or("host must see auto-generated password")?;
    assert_eq!(initial_pw.len(), 8);
    assert!(rr_api_types::validate_password(&initial_pw).is_ok());

    // Advance Alice's private session to InGame so other players can join it.
    let adv_payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), gid),
        TdfField::int(tdf_tag(b"GSTA"), GameState::InGame.as_i64()),
    ])?;
    let adv_frame =
        Fire2Frame::request(COMP_GAME_MANAGER, CMD_ADVANCE_GAME_STATE, 3, adv_payload);
    tls_a.write_app_data(&adv_frame.encode()?).await?;
    let _ = tls_a.read_app_data().await?;
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let list_b = sess_b.refresh_sessions().await?;
    assert_eq!(list_b[0].host_password, None);

    // Bob cannot join without a password or with a wrong password, and cannot change it.
    assert!(
        sess_b
            .set_join_preference(WireSessionPreference::JoinSession { gid })
            .await
            .is_err()
    );
    assert!(
        sess_b
            .set_join_preference_with_options(
                WireSessionPreference::JoinSession { gid },
                None,
                Some("WRONGPW".to_owned()),
            )
            .await
            .is_err()
    );
    assert!(
        sess_b
            .update_session_password(gid, "HACKED99".to_owned())
            .await
            .is_err()
    );

    // Bob joins with the correct auto-generated password and enters the session via Blaze.
    let _ = sess_b
        .set_join_preference_with_options(
            WireSessionPreference::JoinSession { gid },
            None,
            Some(initial_pw.clone()),
        )
        .await?;

    let bound_b = sess_b.bound_bridge_addrs().ok_or("missing bridge B")?;
    let tcp_b = tokio::net::TcpStream::connect(bound_b.blaze_tcp).await?;
    let (mut tls_b, _) =
        rr_protocol::tls::connect_tls11_rc4_client(tcp_b, rr_protocol::tls::VER_SSL30).await?;
    tls_b
        .write_app_data(&login_frame(1, "tok-bob")?.encode()?)
        .await?;
    let _ = tls_b.read_app_data().await?;
    let mm_payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"DUR "), 6000),
        TdfField::string(tdf_tag(b"GNAM"), "BobNextHost"),
        TdfField::int(tdf_tag(b"GSET"), 287),
        TdfField::string(tdf_tag(b"GVER"), "1.0.0"),
        TdfField::int(tdf_tag(b"MODE"), 3),
        TdfField::int(tdf_tag(b"NTOP"), 0),
        TdfField::int(tdf_tag(b"PMAX"), 6),
        IpPairAddr::default().to_union_field(tdf_tag(b"PNET")),
        TdfField::int(tdf_tag(b"PRES"), 1),
        TdfField::int(tdf_tag(b"TID "), 65_535),
        TdfField::int(tdf_tag(b"VOIP"), 0),
    ])?;
    let mm_frame = Fire2Frame::request(
        COMP_GAME_MANAGER,
        rr_protocol::gamemanager::CMD_START_MATCHMAKING,
        2,
        mm_payload,
    );
    tls_b.write_app_data(&mm_frame.encode()?).await?;
    let _ = tls_b.read_app_data().await?;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    // Alice disconnects -> host migration transfers session host ownership to Bob!
    drop(tls_a);
    sess_a.disconnect().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let list_b_after = sess_b.refresh_sessions().await?;
    assert_eq!(list_b_after.len(), 1);
    assert_eq!(list_b_after[0].gid, gid, "Bob must inherit Alice's session");
    assert_eq!(list_b_after[0].host_password.as_deref(), Some(initial_pw.as_str()));
    assert_eq!(sess_c.refresh_sessions().await?[0].host_password, None);

    // Bob (now host) rotates the password.
    sess_b
        .update_session_password(gid, "BOBNEW99".to_owned())
        .await?;
    assert_eq!(
        sess_b.refresh_sessions().await?[0].host_password.as_deref(),
        Some("BOBNEW99")
    );

    // Carol fails with old password, succeeds with new password.
    assert!(
        sess_c
            .set_join_preference_with_options(
                WireSessionPreference::JoinSession { gid },
                None,
                Some(initial_pw),
            )
            .await
            .is_err()
    );
    let _ = sess_c
        .set_join_preference_with_options(
            WireSessionPreference::JoinSession { gid },
            None,
            Some("BOBNEW99".to_owned()),
        )
        .await?;

    // Emptying the session removes its stored password secret.
    drop(tls_b);
    sess_b.disconnect().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!server.lobby().lock().await.is_session_password_protected(gid));

    sess_c.disconnect().await;
    node_a.close().await;
    node_b.close().await;
    node_c.close().await;
    server.shutdown().await;
    Ok(())
}
