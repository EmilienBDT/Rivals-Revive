//! Integration tests for official `NFS14PC` DLC entitlements (`1/29`) and
//! `ByteVault` `Unlocks` endpoints.

use std::net::Ipv4Addr;

use rr_protocol::blaze::{
    BlazeCoreConfig, BlazeCoreRouter, BlazeSessionState, CMD_AUTH_LIST_USER_ENTITLEMENTS2,
    COMP_AUTHENTICATION,
};
use rr_protocol::dlc::{
    BASE_GAME_OFFER_ID, ByteVaultFormat, ByteVaultUnlocksService, DlcId, DlcInventory,
    EntitlementStatus, EntitlementType, GROUP_NFS14PC, MAX_UNLOCK_RECORD_BYTES,
    parse_list_user_entitlements_request, parse_unlocks_route, resolve_list_user_entitlements,
};
use rr_protocol::{
    Fire2Frame, TdfField, TdfListItem, TdfValue, decode_tdf, encode_tdf, find_field, tdf_tag,
};

fn build_entitlements_req(
    buid: i64,
    groups: &[&str],
    etag: Option<&str>,
    prid: Option<&str>,
) -> Vec<u8> {
    let mut fields = vec![
        TdfField::int(tdf_tag(b"BUID"), buid),
        TdfField::list_string(tdf_tag(b"GNLS"), groups.iter().map(|s| (*s).to_owned())),
    ];
    if let Some(tag) = etag {
        fields.push(TdfField::string(tdf_tag(b"ETAG"), tag));
    }
    if let Some(prod) = prid {
        fields.push(TdfField::string(tdf_tag(b"PRID"), prod));
    }
    encode_tdf(&fields).unwrap_or_default()
}

fn decode_entitlement_rows(payload: &[u8]) -> Vec<Vec<TdfField>> {
    let Ok(fields) = decode_tdf(payload) else {
        return Vec::new();
    };
    let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"NLST")) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| match item {
            TdfListItem::Value(TdfValue::Struct(row)) => Some(row.clone()),
            _ => None,
        })
        .collect()
}

fn row_str(row: &[TdfField], tag: [u8; 4]) -> Option<String> {
    match find_field(row, tdf_tag(&tag)) {
        Some(TdfValue::String(s)) => Some(s.clone()),
        _ => None,
    }
}

fn row_int(row: &[TdfField], tag: [u8; 4]) -> Option<i64> {
    match find_field(row, tdf_tag(&tag)) {
        Some(TdfValue::Int(v)) => Some(*v),
        _ => None,
    }
}

#[test]
fn base_game_entitlements_and_empty_unlocks() {
    let inventory = DlcInventory::base_game();
    let payload = build_entitlements_req(100_001, &[GROUP_NFS14PC], None, None);
    let req = parse_list_user_entitlements_request(&payload).expect("parse 1/29");
    let resolved = resolve_list_user_entitlements(5, &req, &inventory, Some(100_001))
        .expect("resolve entitlements");

    assert_eq!(resolved.granted_count, 1);
    assert_eq!(resolved.reported_buid, Some(100_001));
    assert_eq!(resolved.buid_matches_session, Some(true));
    assert_eq!(resolved.reply.component, COMP_AUTHENTICATION);
    assert_eq!(resolved.reply.command, CMD_AUTH_LIST_USER_ENTITLEMENTS2);

    let rows = decode_entitlement_rows(&resolved.reply.payload);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    let tags: Vec<String> = row.iter().map(|f| f.tag.to_label()).collect();
    assert_eq!(
        tags,
        vec![
            "DEVI", "GDAY", "GNAM", "ID  ", "ISCO", "PID ", "PJID", "PRCA", "PRID", "STAT", "STRC",
            "TAG ", "TDAY", "TYPE", "UCNT", "VER ",
        ]
    );
    assert_eq!(row_str(row, *b"GNAM").as_deref(), Some("NFS14PC"));
    assert_eq!(row_str(row, *b"TAG ").as_deref(), Some("ONLINE_ACCESS"));
    assert_eq!(row_str(row, *b"PRID").as_deref(), Some(BASE_GAME_OFFER_ID));
    assert_eq!(row_int(row, *b"PID "), Some(100_001));
    assert_eq!(
        row_int(row, *b"TYPE"),
        Some(i64::from(EntitlementType::OnlineAccess as u8))
    );
    assert_eq!(
        row_int(row, *b"STAT"),
        Some(i64::from(EntitlementStatus::Active as u8))
    );

    // ByteVault Unlocks must return empty listings for base game.
    let mut service = ByteVaultUnlocksService::new();
    for ctx in ["nfs-rivals-pc", "nfs-rivals-common"] {
        let path = format!(
            "/1.0/contexts/{ctx}/categories/Unlocks/recordinfo?recordName=&ownerId=100001&ownerType=NUCLEUS%5FPERSONA&offset=0&maxresultcount=100"
        );
        let json_reply = service
            .handle_request("GET", &path, &[], &inventory, ByteVaultFormat::Json)
            .expect("json")
            .expect("matched");
        assert_eq!(json_reply.status, "200 OK");
        assert_eq!(json_reply.content_type, "application/json");
        assert_eq!(json_reply.body, br#"{"records":[],"totalCount":0}"#);

        let heat_reply = service
            .handle_request("GET", &path, &[], &inventory, ByteVaultFormat::Heat)
            .expect("heat")
            .expect("matched");
        assert_eq!(heat_reply.content_type, "application/heat");
        let decoded = decode_tdf(&heat_reply.body).expect("decode heat");
        assert_eq!(
            find_field(&decoded, tdf_tag(b"TOTL")),
            Some(&TdfValue::Int(0))
        );
    }
}

#[test]
fn partial_dlcs_returns_only_installed_packs_and_filters_groups() {
    let inventory =
        DlcInventory::from_dlcs([DlcId::FerrariEdizioniSpeciali, DlcId::KoenigseggOne1]);
    // Request includes NFS13PC loyalty group — must NOT fabricate NFS13PC entries.
    let payload = build_entitlements_req(42, &["NFS14PC", "NFS13PC"], None, None);
    let req = parse_list_user_entitlements_request(&payload).expect("parse");
    let resolved = resolve_list_user_entitlements(1, &req, &inventory, Some(42)).expect("resolve");
    assert_eq!(resolved.granted_count, 3);

    let tags: Vec<String> = decode_entitlement_rows(&resolved.reply.payload)
        .iter()
        .filter_map(|row| row_str(row, *b"TAG "))
        .collect();
    assert_eq!(
        tags,
        vec!["ONLINE_ACCESS", "FERRARI_EDIZIONI", "KOENIGSEGG_ONE"]
    );

    // Optional ETAG filter narrows response cleanly.
    let filtered_payload = build_entitlements_req(42, &["NFS14PC"], Some("FERRARI_EDIZIONI"), None);
    let filtered_req = parse_list_user_entitlements_request(&filtered_payload).expect("parse");
    let filtered_outcome =
        resolve_list_user_entitlements(2, &filtered_req, &inventory, Some(42)).expect("resolve");
    assert_eq!(filtered_outcome.granted_count, 1);

    // Token detection from installerdata.xml content ID and Origin Offer ID.
    let detected = DlcInventory::from_detected_tokens(&["1004776", "Origin.OFR.50.0000415"]);
    assert!(detected.contains(DlcId::OnlineAccess));
    assert!(detected.contains(DlcId::ConceptLamborghini));
    assert!(!detected.contains(DlcId::FerrariEdizioniSpeciali));
}

#[test]
fn complete_edition_and_all_official_dlcs_with_overwatch_unlocks() {
    let complete = DlcInventory::complete_edition();
    let req_payload = build_entitlements_req(777, &["NFS14PC"], None, None);
    let req = parse_list_user_entitlements_request(&req_payload).expect("parse");
    let complete_res =
        resolve_list_user_entitlements(1, &req, &complete, Some(777)).expect("resolve");
    assert_eq!(complete_res.granted_count, 7);

    let all = DlcInventory::all_official();
    let all_res = resolve_list_user_entitlements(2, &req, &all, Some(777)).expect("resolve");
    assert_eq!(all_res.granted_count, 9);

    let mut service = ByteVaultUnlocksService::new();
    let path_all = "/1.0/contexts/nfs-rivals-common/categories/Unlocks/recordinfo?ownerId=777&ownerType=NUCLEUS%5FPERSONA&offset=0&maxresultcount=10";
    let reply_json = service
        .handle_request("GET", path_all, &[], &all, ByteVaultFormat::Json)
        .expect("json")
        .expect("matched");
    let parsed: serde_json::Value = serde_json::from_slice(&reply_json.body).expect("valid JSON");
    assert_eq!(parsed["totalCount"], 2);
    assert_eq!(parsed["records"].as_array().map(Vec::len), Some(2));

    // Pagination + filter.
    let path_page = "/1.0/contexts/nfs-rivals-pc/categories/Unlocks/recordinfo?ownerId=777&recordName=bentley&offset=0&maxresultcount=1";
    let page_reply = service
        .handle_request("GET", path_page, &[], &all, ByteVaultFormat::Json)
        .expect("page json")
        .expect("matched");
    let page_parsed: serde_json::Value =
        serde_json::from_slice(&page_reply.body).expect("valid page JSON");
    assert_eq!(page_parsed["totalCount"], 1);
    assert_eq!(
        page_parsed["records"][0]["recordName"],
        "overwatch_bentley_continental_gt_v8"
    );

    // Individual GET returns unlock record body.
    let get_path = "/1.0/contexts/nfs-rivals-pc/categories/Unlocks/records/overwatch_maserati_granturismo_mc_stradale?ownerId=777";
    let rec_reply = service
        .handle_request("GET", get_path, &[], &all, ByteVaultFormat::Json)
        .expect("get record")
        .expect("matched");
    assert_eq!(rec_reply.status, "200 OK");
    assert!(
        String::from_utf8_lossy(&rec_reply.body)
            .contains("overwatch_maserati_granturismo_mc_stradale")
    );
    let wire = rec_reply.to_http_bytes();
    assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"));

    // Heat format returns TDF LIST + TOTL.
    let heat_reply = service
        .handle_request("GET", path_all, &[], &all, ByteVaultFormat::Heat)
        .expect("heat")
        .expect("matched");
    let heat_fields = decode_tdf(&heat_reply.body).expect("decode heat");
    assert_eq!(
        find_field(&heat_fields, tdf_tag(b"TOTL")),
        Some(&TdfValue::Int(2))
    );
}

#[test]
fn list_user_entitlements_extracts_buid_and_detects_identity_mismatch() {
    let mut router = BlazeCoreRouter::new(BlazeCoreConfig::default());
    let mut session = BlazeSessionState::new(Ipv4Addr::LOCALHOST);
    session.uid = Some(555_000);
    session.dlc_inventory = DlcInventory::complete_edition();

    let payload = build_entitlements_req(999_111, &["NFS14PC"], None, None);
    let frame = Fire2Frame::request(
        COMP_AUTHENTICATION,
        CMD_AUTH_LIST_USER_ENTITLEMENTS2,
        12,
        payload.clone(),
    );
    let out = router
        .handle_frame(&mut session, &frame, 1_797_975_000)
        .expect("handle 1/29")
        .expect("handled");
    assert_eq!(session.persona_id, Some(999_111));
    assert_eq!(decode_entitlement_rows(&out.reply.payload).len(), 7);

    let req = parse_list_user_entitlements_request(&payload).expect("parse");
    let mismatch = resolve_list_user_entitlements(12, &req, &session.dlc_inventory, session.uid)
        .expect("resolve mismatch");
    assert_eq!(mismatch.buid_matches_session, Some(false));
}

#[test]
fn bytevault_unlocks_writes_roundtrip_and_rejects_path_traversal() {
    let mut service = ByteVaultUnlocksService::new();
    let inventory = DlcInventory::base_game();

    let put_path = "/1.0/contexts/nfs-rivals-pc/categories/Unlocks/records/custom_unlock?ownerId=42&ownerType=NUCLEUS%5FPERSONA";
    let body = br#"{"item":"livery_01"}"#;
    let put_reply = service
        .handle_request("PUT", put_path, body, &inventory, ByteVaultFormat::Json)
        .expect("put")
        .expect("matched");
    assert_eq!(put_reply.status, "200 OK");

    let get_reply = service
        .handle_request("GET", put_path, &[], &inventory, ByteVaultFormat::Json)
        .expect("get")
        .expect("matched");
    assert_eq!(get_reply.status, "200 OK");
    assert_eq!(get_reply.body, body);

    // Oversize write rejected.
    let huge = vec![b'A'; MAX_UNLOCK_RECORD_BYTES + 1];
    let bad_size = service
        .handle_request("PUT", put_path, &huge, &inventory, ByteVaultFormat::Json)
        .expect("oversize")
        .expect("matched");
    assert_eq!(bad_size.status, "400 Bad Request");

    // Unknown record returns 404.
    let missing = service
        .handle_request(
            "GET",
            "/1.0/contexts/nfs-rivals-pc/categories/Unlocks/records/missing?ownerId=42",
            &[],
            &inventory,
            ByteVaultFormat::Json,
        )
        .expect("missing")
        .expect("matched");
    assert_eq!(missing.status, "404 Not Found");

    // Path traversal & unknown contexts rejected cleanly.
    for bad in [
        "/1.0/contexts/nfs-rivals-pc/categories/Unlocks/records/../secret?ownerId=42",
        "/1.0/contexts/nfs-rivals-pc/categories/Unlocks/records/%2e%2e%2fsecret?ownerId=42",
        "/1.0/contexts/other-game/categories/Unlocks/recordinfo?ownerId=42",
    ] {
        assert_eq!(parse_unlocks_route("GET", bad), None);
    }
}
