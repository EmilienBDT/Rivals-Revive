//! Regression tests for `Stats` (`7`), `AssociationLists` (`25`), `GameReporting` (`28`),
//! `NFS` `SpeedWalls` (`2050/20`), and anti-crash `Autolog` recommendations (`2050/21`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rr_protocol::fire2::{Fire2Frame, Fire2MessageType};
use rr_protocol::nfs::{
    AUTOLOG_STORY_TEMPLATES, AutologContext, CMD_ASSOC_GET_LISTS, CMD_GAME_REPORTING_SUBMIT,
    CMD_NFS_GET_AUTOLOG_PLAYLIST, CMD_NFS_GET_GEOLOCATION_INFO,
    CMD_NFS_GET_IN_GAME_RECOMMENDATIONS, CMD_NFS_GET_IN_GAME_SPEED_WALLS,
    CMD_NFS_GET_SPECIAL_GUEST_INFO, CMD_NFS_GET_SPECIAL_GUEST_SPEED_WALL,
    CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE, CMD_STATS_GET_KEY_SCOPES_MAP, CMD_STATS_GET_STAT_GROUP,
    CMD_STATS_GET_STATS_BY_GROUP_ASYNC, COMP_ASSOCIATION_LISTS, COMP_GAME_REPORTING, COMP_NFS,
    COMP_STATS, NOTIFY_STATS_GET_STATS_ASYNC, NfsAuxiliaryRouter, PlayerStatsStore,
    RECOMMENDATIONS_MAX_PAYLOAD, REPORT_TDF_ID, UserRelationType, build_recommendations_for_player,
    parse_game_report, primary_stat,
};
use rr_protocol::tdf::{
    TdfField, TdfListItem, TdfValue, TdfVariable, TdfWireType, decode_tdf, encode_tdf, find_field,
    tdf_tag,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("rivals_revive_nfs_{label}_{pid}_{id}"))
}

fn encode_report_frame(
    seq: u16,
    category: &str,
    uid: i64,
    entity_id: i64,
    ints: &[(&str, i64)],
    floats: &[(&str, f32)],
    strings: &[(&str, &str)],
) -> Result<Fire2Frame, rr_protocol::ProtocolError> {
    let int_stats = TdfField::new(
        tdf_tag(b"STAI"),
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::Int,
            entries: ints
                .iter()
                .map(|&(k, v)| (TdfValue::String(k.to_owned()), TdfValue::Int(v)))
                .collect(),
        },
    );
    let float_stats = TdfField::new(
        tdf_tag(b"STAF"),
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::Float,
            entries: floats
                .iter()
                .map(|&(k, v)| (TdfValue::String(k.to_owned()), TdfValue::Float(v)))
                .collect(),
        },
    );
    let str_stats = TdfField::new(
        tdf_tag(b"STAS"),
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::String,
            entries: strings
                .iter()
                .map(|&(k, v)| {
                    (
                        TdfValue::String(k.to_owned()),
                        TdfValue::String(v.to_owned()),
                    )
                })
                .collect(),
        },
    );
    let plyr_map = TdfField::new(
        tdf_tag(b"PLYR"),
        TdfValue::Map {
            key_type: TdfWireType::Int,
            val_type: TdfWireType::Struct,
            entries: vec![(
                TdfValue::Int(uid),
                TdfValue::Struct(vec![
                    TdfField::int(tdf_tag(b"ENTI"), entity_id),
                    float_stats,
                    int_stats,
                    str_stats,
                ]),
            )],
        },
    );
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"FNSH"), 1),
        TdfField::structure(
            tdf_tag(b"RPRT"),
            vec![
                TdfField::new(
                    tdf_tag(b"GAME"),
                    TdfValue::Variable(Some(TdfVariable {
                        tdf_id: REPORT_TDF_ID,
                        fields: vec![TdfField::structure(tdf_tag(b"GAME"), vec![plyr_map])],
                    })),
                ),
                TdfField::int(tdf_tag(b"GRID"), 77),
                TdfField::string(tdf_tag(b"GTYP"), category),
            ],
        ),
    ])?;
    Ok(Fire2Frame::request(
        COMP_GAME_REPORTING,
        CMD_GAME_REPORTING_SUBMIT,
        seq,
        payload,
    ))
}

fn persona_name(uid: i64) -> String {
    match uid {
        100 => "Me".to_owned(),
        200 => "RivalA".to_owned(),
        300 => "RivalB".to_owned(),
        400 => "Unconfirmed".to_owned(),
        other => format!("P{other}"),
    }
}

fn decode_int(fields: &[TdfField], tag: [u8; 4]) -> Option<i64> {
    match find_field(fields, tdf_tag(&tag)) {
        Some(TdfValue::Int(v)) => Some(*v),
        _ => None,
    }
}

fn decode_str(fields: &[TdfField], tag: [u8; 4]) -> Option<&str> {
    match find_field(fields, tdf_tag(&tag)) {
        Some(TdfValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn assert_recommendations_invariants(payload: &[u8], max_payload: usize) -> (Vec<i64>, Vec<i64>) {
    assert!(
        payload.len() <= max_payload,
        "payload {} exceeds limit {max_payload}",
        payload.len()
    );
    if payload.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let fields = decode_tdf(payload).unwrap_or_default();
    let mut spwa_keys = Vec::new();
    if let Some(TdfValue::Map { entries, .. }) = find_field(&fields, tdf_tag(b"SPWA")) {
        for (k, _) in entries {
            if let TdfValue::Int(swid) = k {
                spwa_keys.push(*swid);
            }
        }
    }
    let mut sorted_keys = spwa_keys.clone();
    sorted_keys.sort_unstable();
    assert_eq!(
        spwa_keys, sorted_keys,
        "SPWA keys must be strictly ascending"
    );
    let spwa_set: BTreeSet<i64> = spwa_keys.iter().copied().collect();

    let mut rec_swids = Vec::new();
    if let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"RILI")) {
        for item in items {
            let TdfListItem::Value(TdfValue::Struct(rival)) = item else {
                continue;
            };
            let Some(TdfValue::List { items: recs, .. }) = find_field(rival, tdf_tag(b"RECM"))
            else {
                continue;
            };
            assert!(!recs.is_empty(), "rival MUST NOT have empty RECM");
            for rec_item in recs {
                let TdfListItem::Value(TdfValue::Struct(rec)) = rec_item else {
                    continue;
                };
                if let Some(swid) = decode_int(rec, *b"SWID") {
                    assert!(
                        spwa_set.contains(&swid),
                        "RECM swid {swid} missing from SPWA"
                    );
                    rec_swids.push(swid);
                }
                for tag in [*b"TITL", *b"STOT", *b"STOB"] {
                    if let Some(tpl) = decode_str(rec, tag) {
                        assert!(
                            AUTOLOG_STORY_TEMPLATES.contains(&tpl),
                            "unknown Autolog template {tpl}"
                        );
                    }
                }
            }
        }
    }
    (spwa_keys, rec_swids)
}

#[test]
fn game_reporting_parses_persists_and_recovers_from_corrupt_json() {
    let dir = unique_temp_dir("store");
    let mut store = PlayerStatsStore::open(&dir);
    let ctx = AutologContext {
        requester_uid: 100,
        allowed_uids: BTreeSet::from([100]),
        ..AutologContext::default()
    };

    // Two event reports for the same entity: lower eventTime must win.
    let slow = encode_report_frame(
        1,
        "DirectedRaces11111111",
        100,
        5001,
        &[("vehicleUsed", 10)],
        &[("eventTime", 120.5)],
        &[("carName", "A")],
    )
    .unwrap();
    let parsed_slow = parse_game_report(&slow.payload).unwrap();
    assert_eq!(parsed_slow.tdf_id, REPORT_TDF_ID);
    assert_eq!(parsed_slow.category, "DirectedRaces11111111");
    store.record_report(&parsed_slow, 1_000).unwrap();

    let fast = encode_report_frame(
        2,
        "DirectedRaces22222222",
        100,
        5001,
        &[("vehicleUsed", 12)],
        &[("eventTime", 95.25)],
        &[("carName", "B")],
    )
    .unwrap();
    let out = NfsAuxiliaryRouter::handle_frame(&fast, &mut store, &ctx, 1_010, persona_name)
        .unwrap()
        .unwrap();
    assert_eq!(out.reply.component, COMP_GAME_REPORTING);
    assert_eq!(out.reply.msg_type, Fire2MessageType::Reply);

    let rows = store.rows_for_entity(5001, &BTreeSet::from([100]), persona_name);
    assert_eq!(rows.len(), 1);
    let best = primary_stat(&rows[0].ints, &rows[0].floats).unwrap();
    assert_eq!(best.name, "eventTime");
    assert!(best.lower_is_better);
    assert!((best.value - 95.25).abs() < 0.01);
    assert_eq!(
        rows[0].strings.get("carName").map(String::as_str),
        Some("B")
    );

    // Corrupt snapshot JSON and ensure reopen replays JSONL journal cleanly.
    let stats_file = dir.join("stats").join("100.json");
    fs::write(&stats_file, b"{corrupt json").unwrap();
    let recovered = PlayerStatsStore::open(&dir);
    let rec_rows = recovered.rows_for_entity(5001, &BTreeSet::from([100]), persona_name);
    assert_eq!(rec_rows.len(), 1);
    assert_eq!(
        rec_rows[0].strings.get("carName").map(String::as_str),
        Some("B")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stats_association_lists_and_geolocation_replies() {
    let mut store = PlayerStatsStore::new_in_memory();
    let ctx = AutologContext {
        requester_uid: 100,
        country: "FR".to_owned(),
        ..AutologContext::default()
    };

    // Stats.getKeyScopesMap (7/15)
    let r_scopes = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_STATS, CMD_STATS_GET_KEY_SCOPES_MAP, 1, vec![]),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    assert_eq!(r_scopes.reply.command, CMD_STATS_GET_KEY_SCOPES_MAP);

    // Stats.getStatGroup (7/4)
    let req_group = encode_tdf(&[TdfField::string(tdf_tag(b"NAME"), "AllDriveStats")]).unwrap();
    let r_group = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_STATS, CMD_STATS_GET_STAT_GROUP, 2, req_group),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    let group_fields = decode_tdf(&r_group.reply.payload).unwrap();
    assert_eq!(decode_str(&group_fields, *b"NAME"), Some("AllDriveStats"));

    // Stats.getStatsByGroupAsync (7/16) -> empty reply + 7/0x32 notification with LAST=1.
    let req_async = encode_tdf(&[
        TdfField::list_int(tdf_tag(b"EID "), [100, 200]),
        TdfField::string(tdf_tag(b"NAME"), "AllDriveStats"),
        TdfField::int(tdf_tag(b"VID "), 9),
    ])
    .unwrap();
    let r_async = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_STATS, CMD_STATS_GET_STATS_BY_GROUP_ASYNC, 3, req_async),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    assert_eq!(r_async.notifications.len(), 1);
    assert_eq!(
        r_async.notifications[0].command,
        NOTIFY_STATS_GET_STATS_ASYNC
    );
    let note_fields = decode_tdf(&r_async.notifications[0].payload).unwrap();
    assert_eq!(decode_int(&note_fields, *b"LAST"), Some(1));
    assert_eq!(decode_int(&note_fields, *b"VID "), Some(9));

    // AssociationLists.getLists (25/6)
    let r_lists = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_ASSOCIATION_LISTS, CMD_ASSOC_GET_LISTS, 4, vec![]),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    assert_eq!(r_lists.reply.component, COMP_ASSOCIATION_LISTS);

    // NFS.getGeolocationInfo (2050/38)
    let r_geo = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_NFS, CMD_NFS_GET_GEOLOCATION_INFO, 5, vec![]),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    let geo_fields = decode_tdf(&r_geo.reply.payload).unwrap();
    assert_eq!(decode_str(&geo_fields, *b"CNTY"), Some("FR"));
    assert_eq!(decode_int(&geo_fields, *b"ID  "), Some(100));
}

#[test]
fn special_guest_and_autolog_playlist_clean_empty_replies() {
    let mut store = PlayerStatsStore::new_in_memory();
    let ctx = AutologContext {
        requester_uid: 100,
        ..AutologContext::default()
    };

    // 2050/39 getSpecialGuestInfo
    let r_info = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_NFS, CMD_NFS_GET_SPECIAL_GUEST_INFO, 1, vec![]),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    let info_fields = decode_tdf(&r_info.reply.payload).unwrap();
    let tags: Vec<String> = info_fields.iter().map(|f| f.tag.to_label()).collect();
    assert_eq!(tags, vec!["BLIS", "SPGN", "SPGT", "SPLA", "STAI"]);

    // 2050/41 getSpecialGuestSpeedWall
    let sw_req = encode_tdf(&[
        TdfField::int(tdf_tag(b"BLID"), 100),
        TdfField::list_int(tdf_tag(b"SWIS"), [10, 20]),
    ])
    .unwrap();
    let r_sg_sw = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_NFS, CMD_NFS_GET_SPECIAL_GUEST_SPEED_WALL, 2, sw_req),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    let sg_fields = decode_tdf(&r_sg_sw.reply.payload).unwrap();
    assert!(find_field(&sg_fields, tdf_tag(b"ROWS")).is_some());
    assert!(find_field(&sg_fields, tdf_tag(b"SPWA")).is_some());

    // 2050/29 getAutologPlaylist
    let pl_req = encode_tdf(&[TdfField::int(tdf_tag(b"BLID"), 100)]).unwrap();
    let r_pl = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_NFS, CMD_NFS_GET_AUTOLOG_PLAYLIST, 3, pl_req),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    let pl_fields = decode_tdf(&r_pl.reply.payload).unwrap();
    assert_eq!(decode_int(&pl_fields, *b"BLID"), Some(100));
    assert!(find_field(&pl_fields, tdf_tag(b"PLAY")).is_some());
    assert!(find_field(&pl_fields, tdf_tag(b"ROWS")).is_some());

    // 2050/31 setRecommendationRivalScore
    let r_score = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_NFS, CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE, 4, vec![]),
        &mut store,
        &ctx,
        1_000,
        persona_name,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        r_score.reply.command,
        CMD_NFS_SET_RECOMMENDATION_RIVAL_SCORE
    );
}

#[test]
fn speed_walls_relations_and_unconfirmed_identity_exclusion() {
    let mut store = PlayerStatsStore::new_in_memory();
    for (uid, speed, seq) in [
        (100, 120.0_f32, 1),
        (200, 150.0_f32, 2),
        (400, 199.0_f32, 3),
    ] {
        let rep = parse_game_report(
            &encode_report_frame(
                seq,
                "SpeedCameras00596c35",
                uid,
                777,
                &[],
                &[("speed", speed)],
                &[],
            )
            .unwrap()
            .payload,
        )
        .unwrap();
        store.record_report(&rep, 1_000).unwrap();
    }

    let ctx = AutologContext {
        requester_uid: 100,
        allowed_uids: BTreeSet::from([100, 200, 400]),
        unconfirmed_uids: BTreeSet::from([400]),
        rival_relation: UserRelationType::Friend,
        ..AutologContext::default()
    };
    let req = encode_tdf(&[
        TdfField::int(tdf_tag(b"BLID"), 100),
        TdfField::list_int(tdf_tag(b"SWIS"), [777]),
    ])
    .unwrap();
    let out = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_NFS, CMD_NFS_GET_IN_GAME_SPEED_WALLS, 10, req),
        &mut store,
        &ctx,
        1_005,
        persona_name,
    )
    .unwrap()
    .unwrap();

    let fields = decode_tdf(&out.reply.payload).unwrap();
    let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"SPWA")) else {
        panic!("missing SPWA");
    };
    let Some(TdfListItem::Value(TdfValue::Struct(wall))) = items.first() else {
        panic!("missing wall 777");
    };
    let Some(TdfValue::List { items: rows, .. }) = find_field(wall, tdf_tag(b"ROWS")) else {
        panic!("missing ROWS");
    };
    assert_eq!(rows.len(), 2, "unconfirmed uid 400 must be excluded");
    let mut relations = BTreeMap::new();
    for row_item in rows {
        let TdfListItem::Value(TdfValue::Struct(rf)) = row_item else {
            continue;
        };
        let Some(TdfValue::Struct(blus)) = find_field(rf, tdf_tag(b"BLUS")) else {
            continue;
        };
        if let (Some(id), Some(rel)) = (decode_int(blus, *b"BLIS"), decode_int(blus, *b"URTY")) {
            relations.insert(id, rel);
        }
    }
    assert_eq!(
        relations.get(&100),
        Some(&UserRelationType::LocalPlayer.as_i64())
    );
    assert_eq!(
        relations.get(&200),
        Some(&UserRelationType::Friend.as_i64())
    );
    assert_eq!(relations.get(&400), None);
}

#[test]
fn autolog_recommendations_anti_crash_invariants_speedlist_unconfirmed_templates() {
    let mut store = PlayerStatsStore::new_in_memory();
    let reports = [
        // SpeedCamera 1001: RivalA (200) beats Me (100).
        ("SpeedCameras11111111", 100, 1001, "speed", 100.0_f32),
        ("SpeedCameras11111111", 200, 1001, "speed", 160.0_f32),
        // Speedlist 1002 (type 12): RivalA beats Me, MUST be excluded from RECM.
        ("Speedlist22222222", 100, 1002, "speed", 50.0_f32),
        ("Speedlist22222222", 200, 1002, "speed", 90.0_f32),
        // SpeedCamera 1003: Me beats RivalB (300) -> RivalB has 0 RECM, MUST be excluded from RILI.
        ("SpeedCameras11111111", 100, 1003, "speed", 200.0_f32),
        ("SpeedCameras11111111", 300, 1003, "speed", 110.0_f32),
        // SpeedCamera 1004: Unconfirmed (400) beats Me -> MUST be excluded completely.
        ("SpeedCameras11111111", 100, 1004, "speed", 90.0_f32),
        ("SpeedCameras11111111", 400, 1004, "speed", 250.0_f32),
    ];
    for (idx, &(cat, uid, swid, stat, val)) in reports.iter().enumerate() {
        let rep = parse_game_report(
            &encode_report_frame(
                u16::try_from(idx + 1).unwrap(),
                cat,
                uid,
                swid,
                &[],
                &[(stat, val)],
                &[],
            )
            .unwrap()
            .payload,
        )
        .unwrap();
        store
            .record_report(&rep, 1_000 + i64::try_from(idx).unwrap())
            .unwrap();
    }

    let ctx = AutologContext {
        requester_uid: 100,
        allowed_uids: BTreeSet::from([100, 200, 300, 400]),
        unconfirmed_uids: BTreeSet::from([400]),
        ..AutologContext::default()
    };
    let req = encode_tdf(&[TdfField::int(tdf_tag(b"BLID"), 100)]).unwrap();
    let out = NfsAuxiliaryRouter::handle_frame(
        &Fire2Frame::request(COMP_NFS, CMD_NFS_GET_IN_GAME_RECOMMENDATIONS, 1, req),
        &mut store,
        &ctx,
        2_000,
        persona_name,
    )
    .unwrap()
    .unwrap();

    let (spwa_keys, rec_swids) =
        assert_recommendations_invariants(&out.reply.payload, RECOMMENDATIONS_MAX_PAYLOAD);
    assert_eq!(rec_swids, vec![1001]);
    assert!(spwa_keys.contains(&1001));
    assert!(
        !spwa_keys.contains(&1004),
        "unconfirmed rival wall excluded"
    );

    let fields = decode_tdf(&out.reply.payload).unwrap();
    let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"RILI")) else {
        panic!("missing RILI");
    };
    assert_eq!(items.len(), 1, "only RivalA (200) should remain");
}

#[test]
fn autolog_recommendations_budget_enforces_60kb_and_recm_subset_spwa() {
    let mut store = PlayerStatsStore::new_in_memory();
    let padding = "X".repeat(120);
    // Populate 350 speed walls across 3 rivals so naive payload exceeds 60 KB.
    for swid in 10_000_i64..10_350 {
        for (uid, speed) in [(100, 80.0_f32), (200, 140.0_f32), (300, 160.0_f32)] {
            let rep = parse_game_report(
                &encode_report_frame(
                    1,
                    "SpeedCameras00596c35",
                    uid,
                    swid,
                    &[("vehicleUsed", 42)],
                    &[("speed", speed)],
                    &[("meta", &padding)],
                )
                .unwrap()
                .payload,
            )
            .unwrap();
            store.record_report(&rep, swid).unwrap();
        }
    }

    let ctx_60k = AutologContext {
        requester_uid: 100,
        allowed_uids: BTreeSet::from([100, 200, 300]),
        max_payload: RECOMMENDATIONS_MAX_PAYLOAD,
        ..AutologContext::default()
    };
    let (frame_60k, report_60k) =
        build_recommendations_for_player(1, &store, &ctx_60k, persona_name).unwrap();
    let (spwa_60k, rec_60k) =
        assert_recommendations_invariants(&frame_60k.payload, RECOMMENDATIONS_MAX_PAYLOAD);
    assert!(report_60k.walls_sent > 0 && !spwa_60k.is_empty());
    assert_ne!(rec_60k, [] as [i64; 0]);

    // Tight 4 000-byte budget must also preserve RECM ⊆ SPWA and never leave empty RECM.
    let ctx_tight = AutologContext {
        max_payload: 4_000,
        ..ctx_60k.clone()
    };
    let (frame_tight, report_tight) =
        build_recommendations_for_player(2, &store, &ctx_tight, persona_name).unwrap();
    assert_recommendations_invariants(&frame_tight.payload, 4_000);
    assert!(report_tight.walls_sent < report_60k.walls_sent);

    // Impossible budget (50 bytes) returns a clean empty 2050/21 reply.
    let ctx_tiny = AutologContext {
        max_payload: 50,
        ..ctx_60k
    };
    let (frame_tiny, report_tiny) =
        build_recommendations_for_player(3, &store, &ctx_tiny, persona_name).unwrap();
    assert_eq!(frame_tiny.payload, [] as [u8; 0]);
    assert_eq!(report_tiny.walls_sent, 0);
}
