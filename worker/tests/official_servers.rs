//! Native state tests for the `OfficialServerRegistry` Durable Object backing
//! permanent `--relay-only` official public servers.

use rr_api_types::{
    IROH_ALPN_STR, IrohEndpointInfo, PROTOCOL_VERSION, ServerEntry, ServerStatus, ServerVisibility,
};
use rr_worker::http::WorkerError;
use rr_worker::public_servers::{
    DEFAULT_OFFICIAL_TTL_SECS, MAX_OFFICIAL_SERVERS, OfficialHeartbeatRequest,
    OfficialRegistryState, merge_with_community_servers,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn relay_endpoint(seed: char, relay_only: bool) -> IrohEndpointInfo {
    IrohEndpointInfo {
        endpoint_id: std::iter::repeat_n(seed, 64).collect(),
        relay_url: Some("https://relay.example.com".to_owned()),
        relay_only,
        alpn: IROH_ALPN_STR.to_owned(),
    }
}

fn official_hb(
    id: &str,
    name: &str,
    current_players: u16,
    max_players: u16,
    relay_only: bool,
) -> OfficialHeartbeatRequest {
    OfficialHeartbeatRequest {
        id: id.to_owned(),
        name: name.to_owned(),
        current_players,
        max_players,
        active_sessions: 2,
        status: ServerStatus::Online,
        endpoint: relay_endpoint('a', relay_only),
        protocol_version: PROTOCOL_VERSION,
    }
}

#[test]
fn official_registry_upsert_capacity_full_promotion_and_relay_only_guard() -> TestResult {
    let mut state = OfficialRegistryState::default();
    let now = 1_750_000_000u64;

    // Non-relay-only official nodes must be rejected so direct IPs are never exposed.
    assert!(matches!(
        state.upsert_heartbeat(official_hb("off_eu_main", "Official EU", 0, 12, false), now),
        Err(WorkerError::BadRequest(_))
    ));
    // Invalid prefix is rejected.
    assert!(matches!(
        state.upsert_heartbeat(official_hb("pub_wrong", "Official EU", 0, 12, true), now),
        Err(WorkerError::BadRequest(_))
    ));
    // Protocol mismatch is rejected with 426.
    let mut wrong_proto = official_hb("off_eu_main", "Official EU", 0, 12, true);
    wrong_proto.protocol_version = PROTOCOL_VERSION + 1;
    assert!(matches!(
        state.upsert_heartbeat(wrong_proto, now),
        Err(WorkerError::ProtocolMismatch { .. })
    ));

    // Valid heartbeat stores record and auto-promotes Online -> Full when full.
    let rec =
        state.upsert_heartbeat(official_hb("off_eu_main", "Official EU", 12, 12, true), now)?;
    assert_eq!(rec.status, ServerStatus::Full);
    assert_eq!(rec.expires_at_unix, now + DEFAULT_OFFICIAL_TTL_SECS);
    assert_eq!(state.len(), 1);

    // Unlimited official server (max_players = 0) accepts > 6 players and stays Online.
    let unlimited =
        state.upsert_heartbeat(official_hb("off_eu_main", "Official EU", 24, 0, true), now)?;
    assert_eq!(unlimited.status, ServerStatus::Online);
    assert_eq!(unlimited.current_players, 24);
    assert_eq!(unlimited.max_players, 0);

    // Enforces MAX_OFFICIAL_SERVERS upper bound.
    for idx in 1..MAX_OFFICIAL_SERVERS {
        state.upsert_heartbeat(
            official_hb(
                &format!("off_node_{idx}"),
                &format!("Node {idx}"),
                1,
                12,
                true,
            ),
            now,
        )?;
    }
    assert!(matches!(
        state.upsert_heartbeat(official_hb("off_overflow", "Overflow", 0, 12, true), now),
        Err(WorkerError::Conflict(_))
    ));
    Ok(())
}

#[test]
fn official_registry_online_offline_and_clean_removal() -> TestResult {
    let mut state = OfficialRegistryState::default();
    let now = 1_750_000_000u64;

    state.upsert_heartbeat(official_hb("off_eu_main", "Official EU", 5, 12, true), now)?;
    assert_eq!(state.list_active_entries(now).len(), 1);

    // Marking offline zeroes counters and hides the server from the public list.
    assert!(state.mark_offline("off_eu_main", now + 10));
    assert!(!state.mark_offline("off_missing", now + 10));
    let stored = state
        .get("off_eu_main")
        .ok_or("official server should still be stored after mark_offline")?;
    assert_eq!(stored.status, ServerStatus::Offline);
    assert_eq!(stored.current_players, 0);
    assert_eq!(stored.active_sessions, 0);
    assert_eq!(state.list_active_entries(now + 10), []);

    // Clean removal deletes the record completely.
    assert!(state.remove("off_eu_main"));
    assert!(!state.remove("off_eu_main"));
    assert!(state.is_empty());
    Ok(())
}

#[test]
fn official_registry_survives_hibernation_serialization_and_prunes_expired() -> TestResult {
    let mut state = OfficialRegistryState::default();
    let now = 1_750_000_000u64;

    state.upsert_heartbeat(official_hb("off_eu", "Official EU", 3, 12, true), now)?;
    state.upsert_heartbeat(official_hb("off_na", "Official NA", 4, 12, true), now + 60)?;

    // Round-trip through JSON to simulate Durable Object hibernation recovery.
    let serialized = serde_json::to_string(&state)?;
    let mut restored: OfficialRegistryState = serde_json::from_str(&serialized)?;
    assert_eq!(restored, state);
    assert_eq!(
        restored.next_expiration_unix(),
        Some(now + DEFAULT_OFFICIAL_TTL_SECS)
    );

    // At t + 150s, off_eu expires while off_na (updated at t + 60s) stays online.
    let pruned = restored.prune_expired(now + DEFAULT_OFFICIAL_TTL_SECS);
    assert_eq!(pruned, 1);
    let active = restored.list_active_entries(now + DEFAULT_OFFICIAL_TTL_SECS);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, "off_na");
    Ok(())
}

#[test]
fn unified_public_listing_merges_official_and_community_without_leaks() -> TestResult {
    let mut state = OfficialRegistryState::default();
    let now = 1_750_000_000u64;
    state.upsert_heartbeat(official_hb("off_eu", "Official EU", 4, 12, true), now)?;

    let official = state.list_active_entries(now);
    let community = vec![
        ServerEntry {
            id: "pub_community".to_owned(),
            name: "Community Room".to_owned(),
            visibility: ServerVisibility::Public,
            official: false,
            current_players: 2,
            max_players: 6,
            status: ServerStatus::Online,
            endpoint: relay_endpoint('b', false),
            protocol_version: PROTOCOL_VERSION,
            updated_at_unix: now + 30,
        },
        // Defensively ignored if a private entry were ever passed.
        ServerEntry {
            id: "prv_should_not_appear".to_owned(),
            name: "Private Leak".to_owned(),
            visibility: ServerVisibility::Private,
            official: false,
            current_players: 1,
            max_players: 6,
            status: ServerStatus::Online,
            endpoint: relay_endpoint('c', false),
            protocol_version: PROTOCOL_VERSION,
            updated_at_unix: now + 40,
        },
        // Duplicate ID with official entry: official record must win.
        ServerEntry {
            id: "off_eu".to_owned(),
            name: "Spoofed Official".to_owned(),
            visibility: ServerVisibility::Public,
            official: false,
            current_players: 0,
            max_players: 6,
            status: ServerStatus::Online,
            endpoint: relay_endpoint('d', false),
            protocol_version: PROTOCOL_VERSION,
            updated_at_unix: now + 50,
        },
    ];

    let merged = merge_with_community_servers(official, community);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].id, "off_eu");
    assert!(merged[0].official);
    assert_eq!(merged[0].name, "Official EU");
    assert!(merged[0].endpoint.relay_only);
    assert_eq!(merged[1].id, "pub_community");
    assert!(!merged[1].official);
    Ok(())
}
