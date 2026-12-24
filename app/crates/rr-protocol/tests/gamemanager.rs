//! Integration state-machine tests for `Blaze` `GameManager` (component `4`).

use std::net::Ipv4Addr;

use rr_protocol::blaze::common::IpPairAddr;
use rr_protocol::blaze::constants::{COMP_USER_SESSIONS, NOTIFY_USER_ADDED};
use rr_protocol::fire2::{Fire2Frame, Fire2MessageType};
use rr_protocol::gamemanager::{
    AdminOperation, CMD_ADD_ADMIN_PLAYER, CMD_ADVANCE_GAME_STATE, CMD_CREATE_GAME,
    CMD_DESTROY_GAME, CMD_LEAVE_GAME_BY_GROUP, CMD_REMOVE_ADMIN_PLAYER, CMD_REMOVE_PLAYER,
    CMD_RESET_DEDICATED_SERVER, CMD_START_MATCHMAKING, CMD_UPDATE_HOST_MIGRATION_STATUS,
    CMD_UPDATE_MESH_CONNECTION, COMP_GAME_MANAGER, GAME_SETUP_REASON_DATALESS,
    GAME_SETUP_REASON_MATCHMAKING, GAME_SETUP_REASON_RESET_DEDICATED, GameManagerConfig,
    GameManagerEngine, GameState, HostMigrationType, MatchmakingResult, MeshStatus,
    NOTIFY_ADMIN_LIST_CHANGE, NOTIFY_GAME_PLAYER_STATE_CHANGE, NOTIFY_GAME_REMOVED,
    NOTIFY_GAME_SETUP, NOTIFY_HOST_MIGRATION_FINISHED, NOTIFY_HOST_MIGRATION_START,
    NOTIFY_PLATFORM_HOST_INITIALIZED, NOTIFY_PLAYER_JOIN_COMPLETED, NOTIFY_PLAYER_JOINING,
    NOTIFY_PLAYER_REMOVED, PlayerRemovedReason, PlayerState, REJOIN_GRACE_SECS,
    SESSION_MAX_PLAYERS, SessionJoinPreference, SlotType, TargetedNotification,
};
use rr_protocol::tdf::{
    TdfField, TdfListItem, TdfValue, TdfWireType, decode_tdf, encode_tdf, find_field, tdf_tag,
};

fn test_addr(last_octet: u8) -> IpPairAddr {
    IpPairAddr::single(Ipv4Addr::new(192, 0, 2, last_octet), 3659)
}

fn req_create_game(
    cmd: u16,
    seq: u16,
    name: &str,
    membership: &str,
    pmax: i64,
    pcap: &[i64],
    addr: IpPairAddr,
) -> Result<Fire2Frame, rr_protocol::ProtocolError> {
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

fn req_matchmaking(
    seq: u16,
    name: &str,
    pmax: i64,
    addr: IpPairAddr,
    avoid_gids: &[i64],
) -> Result<Fire2Frame, rr_protocol::ProtocolError> {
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

fn req_advance_state(
    seq: u16,
    gid: i64,
    state: GameState,
) -> Result<Fire2Frame, rr_protocol::ProtocolError> {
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

fn req_mesh_top_level(
    seq: u16,
    gid: i64,
    src_uid: i64,
    tgt_uid: i64,
    status: MeshStatus,
) -> Result<Fire2Frame, rr_protocol::ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), gid),
        TdfField::obj_id(tdf_tag(b"SCG "), i64::from(COMP_USER_SESSIONS), 2, src_uid),
        TdfField::int(tdf_tag(b"STAT"), status.as_i64()),
        TdfField::obj_id(tdf_tag(b"TCG "), i64::from(COMP_USER_SESSIONS), 2, tgt_uid),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_UPDATE_MESH_CONNECTION,
        seq,
        payload,
    ))
}

fn req_mesh_targ_list(
    seq: u16,
    gid: i64,
    src_uid: i64,
    tgt_uid: i64,
    status: MeshStatus,
) -> Result<Fire2Frame, rr_protocol::ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"GID "), gid),
        TdfField::list_struct(
            tdf_tag(b"TARG"),
            vec![vec![
                TdfField::obj_id(tdf_tag(b"SCG "), i64::from(COMP_USER_SESSIONS), 2, src_uid),
                TdfField::int(tdf_tag(b"STAT"), status.as_i64()),
                TdfField::obj_id(tdf_tag(b"TCG "), i64::from(COMP_USER_SESSIONS), 2, tgt_uid),
            ]],
        ),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_UPDATE_MESH_CONNECTION,
        seq,
        payload,
    ))
}

fn for_recipient(notes: &[TargetedNotification], uid: i64) -> Vec<(u16, u16)> {
    notes
        .iter()
        .filter(|n| n.recipient_uid == uid)
        .map(|n| (n.frame.component, n.frame.command))
        .collect()
}

fn decode_int(fields: &[TdfField], tag: [u8; 4]) -> Option<i64> {
    match find_field(fields, tdf_tag(&tag)) {
        Some(TdfValue::Int(v)) => Some(*v),
        _ => None,
    }
}

fn extract_reas(payload: &[u8]) -> Option<(u8, Vec<TdfField>)> {
    let fields = decode_tdf(payload).ok()?;
    let Some(TdfValue::Union {
        active,
        member: Some(member),
    }) = find_field(&fields, tdf_tag(b"REAS"))
    else {
        return None;
    };
    let TdfValue::Struct(inner) = &member.value else {
        return None;
    };
    Some((*active, inner.clone()))
}

fn extract_reply_gid(frame: &Fire2Frame) -> Option<i64> {
    let fields = decode_tdf(&frame.payload).ok()?;
    decode_int(&fields, *b"GID ")
}

fn parsed_mm(
    seq: u16,
    name: &str,
    pmax: i64,
    addr: IpPairAddr,
    avoid_gids: &[i64],
) -> Result<rr_protocol::gamemanager::StartMatchmakingRequest, rr_protocol::ProtocolError> {
    let frame = req_matchmaking(seq, name, pmax, addr, avoid_gids)?;
    rr_protocol::gamemanager::parse_start_matchmaking_request(&frame.payload)
}

#[test]
fn create_game_and_reset_dedicated_server_private_session() {
    let mut engine = GameManagerEngine::default();
    engine.register_player(100, "Host", test_addr(1));
    engine.register_player(200, "Guest", test_addr(2));

    // `createGame` (4/1) uses REAS variant 0 (`DatalessSetupContext`).
    let create = req_create_game(
        CMD_CREATE_GAME,
        1,
        "Host",
        "Private",
        6,
        &[6, 0, 0, 0],
        test_addr(1),
    )
    .unwrap();
    let out1 = engine.handle_frame(100, &create, 1_000).unwrap();
    let reply1 = out1.reply.unwrap();
    assert_eq!(reply1.msg_type, Fire2MessageType::Reply);
    let gid1 = extract_reply_gid(&reply1).unwrap();
    assert_eq!(
        for_recipient(&out1.notifications, 100),
        vec![(COMP_GAME_MANAGER, NOTIFY_GAME_SETUP)]
    );
    let (reas1, valu1) = extract_reas(&out1.notifications[0].frame.payload).unwrap();
    assert_eq!(reas1, GAME_SETUP_REASON_DATALESS);
    assert_eq!(decode_int(&valu1, *b"DCTX"), Some(0));

    // `resetDedicatedServer` (4/25) sends PMAX=0, capacity in PCAP, and REAS variant 1 (empty VALU).
    let reset = req_create_game(
        CMD_RESET_DEDICATED_SERVER,
        2,
        "Host",
        "Private",
        0,
        &[6, 0, 0, 0],
        test_addr(1),
    )
    .unwrap();
    let out2 = engine.handle_frame(100, &reset, 1_001).unwrap();
    let reply2 = out2.reply.unwrap();
    assert_eq!(reply2.command, CMD_RESET_DEDICATED_SERVER);
    let gid2 = extract_reply_gid(&reply2).unwrap();
    assert_ne!(gid1, gid2);
    assert_eq!(engine.game(gid2).unwrap().params.max_players, 6);
    let (reas2, valu2) = extract_reas(&out2.notifications[0].frame.payload).unwrap();
    assert_eq!(reas2, GAME_SETUP_REASON_RESET_DEDICATED);
    assert_eq!(valu2, [] as [TdfField; 0]);

    // Advance both private games to InGame: matchmaking must skip both and create a 3rd game.
    engine
        .handle_frame(
            100,
            &req_advance_state(3, gid1, GameState::InGame).unwrap(),
            1_002,
        )
        .unwrap();
    engine
        .handle_frame(
            100,
            &req_advance_state(4, gid2, GameState::InGame).unwrap(),
            1_003,
        )
        .unwrap();

    let mm = req_matchmaking(5, "Guest", 6, test_addr(2), &[]).unwrap();
    let out_mm = engine.handle_frame(200, &mm, 1_004).unwrap();
    let (reas_mm, valu_mm) = extract_reas(&out_mm.notifications[0].frame.payload).unwrap();
    assert_eq!(reas_mm, GAME_SETUP_REASON_MATCHMAKING);
    assert_eq!(
        decode_int(&valu_mm, *b"RSLT"),
        Some(MatchmakingResult::SuccessCreatedGame.as_i64())
    );
    assert_eq!(engine.games().count(), 3);
}

#[allow(clippy::too_many_lines)]
#[test]
fn join_2_to_6_players_clamps_above_six_and_spills_seventh_to_new_session() {
    let mut engine = GameManagerEngine::default();
    for i in 1_i64..=7 {
        engine.register_player(
            i * 100,
            format!("P{i}"),
            test_addr(u8::try_from(i).unwrap()),
        );
    }

    // Player 1 requests PMAX=12; server strictly clamps the session to SESSION_MAX_PLAYERS (6).
    let host_mm = req_matchmaking(1, "P1", 12, test_addr(1), &[]).unwrap();
    let host_out = engine.handle_frame(100, &host_mm, 1_000).unwrap();
    let setup_fields = decode_tdf(&host_out.notifications[0].frame.payload).unwrap();
    let Some(TdfValue::Struct(game_struct)) = find_field(&setup_fields, tdf_tag(b"GAME")) else {
        panic!("missing GAME struct in NotifyGameSetup");
    };
    let gid = decode_int(game_struct, *b"GID ").unwrap();
    assert_eq!(
        engine.game(gid).unwrap().params.max_players,
        SESSION_MAX_PLAYERS
    );
    assert_eq!(
        engine.game(gid).unwrap().params.slot_capacities,
        vec![6, 0, 0, 0]
    );
    engine
        .handle_frame(
            100,
            &req_advance_state(2, gid, GameState::InGame).unwrap(),
            1_001,
        )
        .unwrap();

    // Players 2..=6 join the same session.
    for i in 2_i64..=6 {
        let uid = i * 100;
        let mm = req_matchmaking(
            u16::try_from(i).unwrap(),
            &format!("P{i}"),
            12,
            test_addr(u8::try_from(i).unwrap()),
            &[],
        )
        .unwrap();
        let out = engine.handle_frame(uid, &mm, 1_000 + i).unwrap();
        assert_eq!(out.reply.unwrap().command, CMD_START_MATCHMAKING);

        // Joiner must receive UserAdded for every existing player BEFORE NotifyGameSetup (4/20).
        let joiner_seq = for_recipient(&out.notifications, uid);
        let expected_existing = usize::try_from(i - 1).unwrap();
        assert_eq!(joiner_seq.len(), expected_existing + 1);
        for item in &joiner_seq[..expected_existing] {
            assert_eq!(*item, (COMP_USER_SESSIONS, NOTIFY_USER_ADDED));
        }
        assert_eq!(
            joiner_seq[expected_existing],
            (COMP_GAME_MANAGER, NOTIFY_GAME_SETUP)
        );

        // Existing host must receive UserAdded BEFORE NotifyPlayerJoining (4/21).
        assert_eq!(
            for_recipient(&out.notifications, 100),
            vec![
                (COMP_USER_SESSIONS, NOTIFY_USER_ADDED),
                (COMP_GAME_MANAGER, NOTIFY_PLAYER_JOINING),
            ]
        );

        // Complete mesh: top-level for even players, TARG list for odd players.
        let mesh_frame = if i % 2 == 0 {
            req_mesh_top_level(10, gid, uid, 100, MeshStatus::Connected).unwrap()
        } else {
            req_mesh_targ_list(10, gid, uid, 100, MeshStatus::Connected).unwrap()
        };
        let mesh_out = engine.handle_frame(uid, &mesh_frame, 1_050 + i).unwrap();
        let first_116 = mesh_out
            .notifications
            .iter()
            .position(|n| n.frame.command == NOTIFY_GAME_PLAYER_STATE_CHANGE)
            .unwrap();
        let first_30 = mesh_out
            .notifications
            .iter()
            .position(|n| n.frame.command == NOTIFY_PLAYER_JOIN_COMPLETED)
            .unwrap();
        assert!(first_116 < first_30, "4/116 must strictly precede 4/30");
        assert_eq!(
            for_recipient(&mesh_out.notifications, uid),
            vec![
                (COMP_GAME_MANAGER, NOTIFY_GAME_PLAYER_STATE_CHANGE),
                (COMP_GAME_MANAGER, NOTIFY_PLAYER_JOIN_COMPLETED),
            ]
        );
    }

    // Verify all 6 seats have distinct SID and CSID in 0..=5 and SLOT == PublicParticipant (0).
    let full_session = engine.game(gid).unwrap();
    assert_eq!(full_session.players.len(), SESSION_MAX_PLAYERS);
    let mut slots: Vec<usize> = full_session.players.values().map(|p| p.slot).collect();
    slots.sort_unstable();
    assert_eq!(slots, vec![0, 1, 2, 3, 4, 5]);
    for seated in full_session.players.values() {
        assert_eq!(seated.state, PlayerState::ActiveConnected);
    }

    // Inspect NotifyGameSetup wire payload for Player 2: SID/CSID == 1, SLOT == 0.
    let mut check_engine = GameManagerEngine::default();
    check_engine.register_player(1, "H", test_addr(1));
    check_engine.register_player(2, "G", test_addr(2));
    let (_, gid_a, _) = check_engine
        .start_matchmaking(1, parsed_mm(1, "H", 6, test_addr(1), &[]).unwrap(), 1_000)
        .unwrap();
    check_engine.set_game_state(gid_a, GameState::InGame);
    let (_, _, join_notes) = check_engine
        .start_matchmaking(2, parsed_mm(2, "G", 6, test_addr(2), &[]).unwrap(), 1_001)
        .unwrap();
    let setup_note = join_notes
        .iter()
        .find(|n| n.recipient_uid == 2 && n.frame.command == NOTIFY_GAME_SETUP)
        .unwrap();
    let fields = decode_tdf(&setup_note.frame.payload).unwrap();
    let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"PROS")) else {
        panic!("missing PROS list");
    };
    let Some(TdfListItem::Value(TdfValue::Struct(p2_fields))) = items.get(1) else {
        panic!("missing player 2 in PROS");
    };
    assert_eq!(decode_int(p2_fields, *b"SID "), Some(1));
    assert_eq!(decode_int(p2_fields, *b"CSID"), Some(1));
    assert_eq!(
        decode_int(p2_fields, *b"SLOT"),
        Some(SlotType::PublicParticipant.as_i64())
    );

    // A 7th player cannot enter the full 6-player session and creates Session 2.
    let p7_mm = req_matchmaking(7, "P7", 12, test_addr(7), &[]).unwrap();
    let p7_out = engine.handle_frame(700, &p7_mm, 1_100).unwrap();
    let (reas7, valu7) = extract_reas(&p7_out.notifications[0].frame.payload).unwrap();
    assert_eq!(reas7, GAME_SETUP_REASON_MATCHMAKING);
    assert_eq!(
        decode_int(&valu7, *b"RSLT"),
        Some(MatchmakingResult::SuccessCreatedGame.as_i64())
    );
    assert_eq!(engine.game(gid).unwrap().players.len(), SESSION_MAX_PLAYERS);
    assert_eq!(engine.games().count(), 2);
}

#[test]
fn matchmaking_session_join_preferences_support_browser_selection_and_creation() {
    let mut engine = GameManagerEngine::default();
    for i in 1_i64..=5 {
        engine.register_player(
            i * 100,
            format!("P{i}"),
            test_addr(u8::try_from(i).unwrap()),
        );
    }

    let (_, gid1, _) = engine
        .start_matchmaking_with_preference(
            100,
            parsed_mm(1, "P1", 6, test_addr(1), &[]).unwrap(),
            SessionJoinPreference::Auto,
            1_000,
        )
        .unwrap();
    engine.set_game_state(gid1, GameState::InGame);

    // CreateNewPublic forces a separate public session even though Session 1 only has 1 player.
    let (_, gid2, _) = engine
        .start_matchmaking_with_preference(
            200,
            parsed_mm(2, "P2", 6, test_addr(2), &[]).unwrap(),
            SessionJoinPreference::CreateNewPublic,
            1_001,
        )
        .unwrap();
    assert_ne!(gid1, gid2);
    assert!(engine.game(gid2).unwrap().is_public());
    engine.set_game_state(gid2, GameState::InGame);

    // JoinSession(gid2) places Player 3 directly into Session 2.
    let (_, chosen3, _) = engine
        .start_matchmaking_with_preference(
            300,
            parsed_mm(3, "P3", 6, test_addr(3), &[]).unwrap(),
            SessionJoinPreference::JoinSession(gid2),
            1_002,
        )
        .unwrap();
    assert_eq!(chosen3, gid2);
    assert_eq!(engine.game(gid1).unwrap().players.len(), 1);
    assert_eq!(engine.game(gid2).unwrap().players.len(), 2);

    // CreateNewPrivate opens a private session excluded from public matchmaking.
    let (_, gid_prv, _) = engine
        .start_matchmaking_with_preference(
            400,
            parsed_mm(4, "P4", 6, test_addr(4), &[]).unwrap(),
            SessionJoinPreference::CreateNewPrivate,
            1_003,
        )
        .unwrap();
    assert!(!engine.game(gid_prv).unwrap().is_public());
    engine.set_game_state(gid_prv, GameState::InGame);

    // JoinSession explicitly targeting a private session succeeds from the session browser.
    let (_, chosen5, _) = engine
        .start_matchmaking_with_preference(
            500,
            parsed_mm(5, "P5", 6, test_addr(5), &[]).unwrap(),
            SessionJoinPreference::JoinSession(gid_prv),
            1_004,
        )
        .unwrap();
    assert_eq!(chosen5, gid_prv);

    // JoinSession targeting an unknown session falls back to Auto (gid1, public only).
    engine.register_player(600, "P6", test_addr(6));
    let (_, chosen6, _) = engine
        .start_matchmaking_with_preference(
            600,
            parsed_mm(6, "P6", 6, test_addr(6), &[]).unwrap(),
            SessionJoinPreference::JoinSession(999_999),
            1_005,
        )
        .unwrap();
    assert_eq!(chosen6, gid1);
}

#[test]
fn matchmaking_avoid_list_and_rejoin_grace_rules() {
    let mut engine = GameManagerEngine::default();
    engine.register_player(100, "Host1", test_addr(1));
    engine.register_player(200, "Host2", test_addr(2));
    engine.register_player(300, "Guest", test_addr(3));

    let (_, gid1, _) = engine
        .start_matchmaking(
            100,
            parsed_mm(1, "Host1", 6, test_addr(1), &[]).unwrap(),
            1_000,
        )
        .unwrap();
    engine.set_game_state(gid1, GameState::InGame);
    let (_, gid2, _) = engine
        .start_matchmaking(
            200,
            parsed_mm(2, "Host2", 6, test_addr(2), &[]).unwrap(),
            1_001,
        )
        .unwrap();
    engine.set_game_state(gid2, GameState::InGame);

    // Avoiding gid1 selects gid2.
    let (_, chosen, _) = engine
        .start_matchmaking(
            300,
            parsed_mm(3, "Guest", 6, test_addr(3), &[gid1]).unwrap(),
            1_002,
        )
        .unwrap();
    assert_eq!(chosen, gid2);

    // Single avoided game scenario (laptop waking from sleep): still joins gid1 when not strict.
    let mut solo_engine = GameManagerEngine::default();
    solo_engine.register_player(100, "Host1", test_addr(1));
    solo_engine.register_player(300, "Guest", test_addr(3));
    let (_, only_gid, _) = solo_engine
        .start_matchmaking(
            100,
            parsed_mm(1, "Host1", 6, test_addr(1), &[]).unwrap(),
            1_000,
        )
        .unwrap();
    solo_engine.set_game_state(only_gid, GameState::InGame);

    let (_, joined_after_sleep, _) = solo_engine
        .start_matchmaking(
            300,
            parsed_mm(2, "Guest", 6, test_addr(3), &[only_gid]).unwrap(),
            1_010,
        )
        .unwrap();
    assert_eq!(joined_after_sleep, only_gid);

    // Voluntary leave (GroupLeft) starts 60s grace window -> cannot immediately rejoin.
    solo_engine
        .remove_player(only_gid, 300, PlayerRemovedReason::GroupLeft, 1_020)
        .unwrap();
    let (_, after_voluntary_leave, _) = solo_engine
        .start_matchmaking(
            300,
            parsed_mm(3, "Guest", 6, test_addr(3), &[only_gid]).unwrap(),
            1_030,
        )
        .unwrap();
    assert_ne!(after_voluntary_leave, only_gid);

    // After grace expires, rejoining works again.
    let (_, after_grace, _) = solo_engine
        .start_matchmaking(
            300,
            parsed_mm(4, "Guest", 6, test_addr(3), &[only_gid]).unwrap(),
            1_020 + REJOIN_GRACE_SECS + 1,
        )
        .unwrap();
    assert_eq!(after_grace, only_gid);

    // ConnLost does NOT trigger grace window -> immediate rejoin succeeds.
    solo_engine
        .remove_player(only_gid, 300, PlayerRemovedReason::ConnLost, 2_000)
        .unwrap();
    let (_, after_conn_lost, _) = solo_engine
        .start_matchmaking(
            300,
            parsed_mm(5, "Guest", 6, test_addr(3), &[only_gid]).unwrap(),
            2_001,
        )
        .unwrap();
    assert_eq!(after_conn_lost, only_gid);
}

#[allow(clippy::too_many_lines)]
#[test]
fn normal_leave_remove_player_and_destroy_game() {
    let mut engine = GameManagerEngine::new(GameManagerConfig {
        host_migration: false,
        ..GameManagerConfig::default()
    });
    engine.register_player(100, "Host", test_addr(1));
    engine.register_player(200, "G1", test_addr(2));
    engine.register_player(300, "G2", test_addr(3));

    let (_, gid, _) = engine
        .start_matchmaking(
            100,
            rr_protocol::gamemanager::parse_start_matchmaking_request(
                &req_matchmaking(1, "Host", 6, test_addr(1), &[])
                    .unwrap()
                    .payload,
            )
            .unwrap(),
            1_000,
        )
        .unwrap();
    engine.set_game_state(gid, GameState::InGame);
    for (uid, ip) in [(200, 2), (300, 3)] {
        engine
            .start_matchmaking(
                uid,
                rr_protocol::gamemanager::parse_start_matchmaking_request(
                    &req_matchmaking(2, "G", 6, test_addr(ip), &[])
                        .unwrap()
                        .payload,
                )
                .unwrap(),
                1_001,
            )
            .unwrap();
    }

    // Host promotes G1 (200) to admin (4/106).
    let add_admin = Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_ADD_ADMIN_PLAYER,
        3,
        encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid),
            TdfField::int(tdf_tag(b"PID "), 200),
        ])
        .unwrap(),
    );
    let admin_out = engine.handle_frame(100, &add_admin, 1_002).unwrap();
    assert_eq!(
        for_recipient(&admin_out.notifications, 200),
        vec![(COMP_GAME_MANAGER, NOTIFY_ADMIN_LIST_CHANGE)]
    );

    // G1 leaves via leaveGameByGroup (4/22) -> remaining players get 4/40 then 4/202 Removed.
    let leave = Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_LEAVE_GAME_BY_GROUP,
        4,
        encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid),
            TdfField::int(tdf_tag(b"REAS"), PlayerRemovedReason::GroupLeft.as_i64()),
        ])
        .unwrap(),
    );
    let leave_out = engine.handle_frame(200, &leave, 1_003).unwrap();
    assert_eq!(
        for_recipient(&leave_out.notifications, 100),
        vec![
            (COMP_GAME_MANAGER, NOTIFY_PLAYER_REMOVED),
            (COMP_GAME_MANAGER, NOTIFY_ADMIN_LIST_CHANGE),
        ]
    );
    let admin_rm = decode_tdf(&leave_out.notifications[2].frame.payload).unwrap();
    assert_eq!(
        decode_int(&admin_rm, *b"OPER"),
        Some(AdminOperation::Removed.as_i64())
    );

    // Host removes G2 via removePlayer (4/11) then destroys empty game via destroyGame (4/2).
    let rm_g2 = Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_REMOVE_PLAYER,
        5,
        encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid),
            TdfField::int(tdf_tag(b"PID "), 300),
            TdfField::int(tdf_tag(b"REAS"), PlayerRemovedReason::PlayerKicked.as_i64()),
        ])
        .unwrap(),
    );
    let rm_out = engine.handle_frame(100, &rm_g2, 1_004).unwrap();
    assert_eq!(
        for_recipient(&rm_out.notifications, 100),
        vec![(COMP_GAME_MANAGER, NOTIFY_PLAYER_REMOVED)]
    );

    // Re-add G2 and test host_migration=false destroyGame sends ONLY NotifyGameRemoved (4/16).
    let remove_admin = Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_REMOVE_ADMIN_PLAYER,
        6,
        encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid),
            TdfField::int(tdf_tag(b"PID "), 100),
        ])
        .unwrap(),
    );
    engine.handle_frame(100, &remove_admin, 1_005).unwrap();
    engine
        .start_matchmaking(
            300,
            rr_protocol::gamemanager::parse_start_matchmaking_request(
                &req_matchmaking(7, "G2", 6, test_addr(3), &[])
                    .unwrap()
                    .payload,
            )
            .unwrap(),
            1_006,
        )
        .unwrap();
    let destroy = Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_DESTROY_GAME,
        8,
        encode_tdf(&[TdfField::int(tdf_tag(b"GID "), gid)]).unwrap(),
    );
    let destroy_out = engine.handle_frame(100, &destroy, 1_007).unwrap();
    assert_eq!(
        for_recipient(&destroy_out.notifications, 300),
        vec![(COMP_GAME_MANAGER, NOTIFY_GAME_REMOVED)]
    );
    assert!(engine.game(gid).is_none());
}

#[test]
fn brutal_host_disconnect_and_full_host_migration_sequence() {
    let mut engine = GameManagerEngine::default();
    engine.register_player(100, "Host", test_addr(1));
    engine.register_player(200, "G1", test_addr(2));
    engine.register_player(300, "G2", test_addr(3));

    let (_, gid, _) = engine
        .start_matchmaking(
            100,
            rr_protocol::gamemanager::parse_start_matchmaking_request(
                &req_matchmaking(1, "Host", 6, test_addr(1), &[])
                    .unwrap()
                    .payload,
            )
            .unwrap(),
            1_000,
        )
        .unwrap();
    engine.set_game_state(gid, GameState::InGame);
    for (uid, ip) in [(200, 2), (300, 3)] {
        engine
            .start_matchmaking(
                uid,
                rr_protocol::gamemanager::parse_start_matchmaking_request(
                    &req_matchmaking(2, "G", 6, test_addr(ip), &[])
                        .unwrap()
                        .payload,
                )
                .unwrap(),
                1_001,
            )
            .unwrap();
    }

    // Brutal disconnect of host (100).
    let (mig_notes, started) = engine.disconnect_player(100, 1_010).unwrap();
    assert_eq!(started, vec![gid]);

    // Remaining players (200 lowest slot -> new host, 300) must receive:
    // 4/70 -> 4/40 -> 4/202 (new host migrated) -> 4/202 (old host removed).
    let expected = vec![
        (COMP_GAME_MANAGER, NOTIFY_HOST_MIGRATION_START),
        (COMP_GAME_MANAGER, NOTIFY_PLAYER_REMOVED),
        (COMP_GAME_MANAGER, NOTIFY_ADMIN_LIST_CHANGE),
        (COMP_GAME_MANAGER, NOTIFY_ADMIN_LIST_CHANGE),
    ];
    assert_eq!(for_recipient(&mig_notes, 200), expected);
    assert_eq!(for_recipient(&mig_notes, 300), expected);

    let g = engine.game(gid).unwrap();
    assert_eq!(g.host_uid, 200);
    assert_eq!(g.creator_uid, 100);
    assert!(g.migrated);
    assert_eq!(g.state, GameState::Migrating);

    // Split status reports: Platform (1) first -> 4/71 only, still migrating.
    let plat_req = Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_UPDATE_HOST_MIGRATION_STATUS,
        10,
        encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid),
            TdfField::int(tdf_tag(b"MTYP"), HostMigrationType::Platform.as_i64()),
        ])
        .unwrap(),
    );
    let plat_out = engine.handle_frame(200, &plat_req, 1_012).unwrap();
    assert_eq!(
        for_recipient(&plat_out.notifications, 200),
        vec![(COMP_GAME_MANAGER, NOTIFY_PLATFORM_HOST_INITIALIZED)]
    );
    assert_eq!(engine.game(gid).unwrap().state, GameState::Migrating);

    // Topology (0) second -> 4/60 and restores InGame.
    let topo_req = Fire2Frame::request(
        COMP_GAME_MANAGER,
        CMD_UPDATE_HOST_MIGRATION_STATUS,
        11,
        encode_tdf(&[
            TdfField::int(tdf_tag(b"GID "), gid),
            TdfField::int(tdf_tag(b"MTYP"), HostMigrationType::Topology.as_i64()),
        ])
        .unwrap(),
    );
    let topo_out = engine.handle_frame(200, &topo_req, 1_013).unwrap();
    assert_eq!(
        for_recipient(&topo_out.notifications, 200),
        vec![(COMP_GAME_MANAGER, NOTIFY_HOST_MIGRATION_FINISHED)]
    );
    assert_eq!(
        for_recipient(&topo_out.notifications, 300),
        vec![(COMP_GAME_MANAGER, NOTIFY_HOST_MIGRATION_FINISHED)]
    );
    let g_after = engine.game(gid).unwrap();
    assert_eq!(g_after.state, GameState::InGame);
    assert_eq!(g_after.migrating_from, 0);
    assert_eq!(g_after.creator_uid, 100);
}

#[test]
fn host_migration_safety_timer_completes_stalled_migration() {
    let mut engine = GameManagerEngine::new(GameManagerConfig {
        migration_timeout_secs: 15,
        ..GameManagerConfig::default()
    });
    engine.register_player(100, "Host", test_addr(1));
    engine.register_player(200, "G1", test_addr(2));

    let (_, gid, _) = engine
        .start_matchmaking(
            100,
            rr_protocol::gamemanager::parse_start_matchmaking_request(
                &req_matchmaking(1, "Host", 6, test_addr(1), &[])
                    .unwrap()
                    .payload,
            )
            .unwrap(),
            1_000,
        )
        .unwrap();
    engine.set_game_state(gid, GameState::InGame);
    engine
        .start_matchmaking(
            200,
            rr_protocol::gamemanager::parse_start_matchmaking_request(
                &req_matchmaking(2, "G1", 6, test_addr(2), &[])
                    .unwrap()
                    .payload,
            )
            .unwrap(),
            1_001,
        )
        .unwrap();

    engine.disconnect_player(100, 1_010).unwrap();
    assert_eq!(engine.game(gid).unwrap().state, GameState::Migrating);

    // Before timeout: nothing emitted.
    assert_eq!(
        engine.tick_migrations(1_024).unwrap(),
        [] as [TargetedNotification; 0]
    );

    // At timeout: forces 4/71 then 4/60 and restores InGame.
    let timeout_notes = engine.tick_migrations(1_025).unwrap();
    assert_eq!(
        for_recipient(&timeout_notes, 200),
        vec![
            (COMP_GAME_MANAGER, NOTIFY_PLATFORM_HOST_INITIALIZED),
            (COMP_GAME_MANAGER, NOTIFY_HOST_MIGRATION_FINISHED),
        ]
    );
    assert_eq!(engine.game(gid).unwrap().state, GameState::InGame);

    // Idempotent second call emits nothing.
    assert_eq!(
        engine.force_finish_migration(gid).unwrap(),
        [] as [TargetedNotification; 0]
    );
    assert_eq!(
        engine.tick_migrations(2_000).unwrap(),
        [] as [TargetedNotification; 0]
    );
}
