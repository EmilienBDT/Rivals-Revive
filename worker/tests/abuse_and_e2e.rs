//! Abuse-resistance and end-to-end integration tests exercising `auth`,
//! `directory`, `public_servers`, and `http` guards together.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use rr_api_types::{
    ApiErrorCode, DIRECTORY_TTL_SECS, HeartbeatRequest, IROH_ALPN_STR, IrohEndpointInfo,
    JoinPrivateRequest, PROTOCOL_VERSION, RegisterServerRequest, ServerStatus, ServerVisibility,
};
use rr_worker::auth::{
    DEFAULT_HOST_TOKEN_TTL_SECS, RateLimitPolicy, WasmArgon2Params, sign_host_token,
};
use rr_worker::directory::{DirectoryService, MemoryDirectoryKv};
use rr_worker::http::{MAX_JSON_BODY_BYTES, WorkerError};
use rr_worker::public_servers::{
    OfficialHeartbeatRequest, OfficialRegistryState, merge_with_community_servers,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TEST_SECRET: &str = "rivals-revive-e2e-hmac-secret-at-least-32-bytes!!";
const OTHER_SECRET: &str = "rivals-revive-forged-hmac-secret-at-least-32-bytes";

fn block_on_ready<F: Future>(future: F) -> Result<F::Output, Box<dyn std::error::Error>> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pin!(future).poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => Err("in-memory future unexpectedly yielded Pending".into()),
    }
}

fn valid_endpoint(seed: char, relay_only: bool) -> IrohEndpointInfo {
    IrohEndpointInfo {
        endpoint_id: std::iter::repeat_n(seed, 64).collect(),
        relay_url: Some("https://relay.example.com".to_owned()),
        relay_only,
        alpn: IROH_ALPN_STR.to_owned(),
    }
}

#[test]
fn rejects_invalid_iroh_endpoint_ids_alpn_and_relay_urls() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    let bad_endpoints = [
        IrohEndpointInfo {
            endpoint_id: "deadbeef".to_owned(),
            relay_url: None,
            relay_only: false,
            alpn: IROH_ALPN_STR.to_owned(),
        },
        IrohEndpointInfo {
            endpoint_id: std::iter::repeat_n('z', 64).collect(),
            relay_url: None,
            relay_only: false,
            alpn: IROH_ALPN_STR.to_owned(),
        },
        IrohEndpointInfo {
            endpoint_id: std::iter::repeat_n('a', 65).collect(),
            relay_url: None,
            relay_only: false,
            alpn: IROH_ALPN_STR.to_owned(),
        },
        IrohEndpointInfo {
            endpoint_id: std::iter::repeat_n('a', 64).collect(),
            relay_url: Some("http://insecure.example.com".to_owned()),
            relay_only: false,
            alpn: IROH_ALPN_STR.to_owned(),
        },
        IrohEndpointInfo {
            endpoint_id: std::iter::repeat_n('a', 64).collect(),
            relay_url: Some("https://relay.example.com/with space".to_owned()),
            relay_only: false,
            alpn: IROH_ALPN_STR.to_owned(),
        },
        IrohEndpointInfo {
            endpoint_id: std::iter::repeat_n('a', 64).collect(),
            relay_url: None,
            relay_only: false,
            alpn: "wrong-alpn/9".to_owned(),
        },
    ];

    for (idx, ep) in bad_endpoints.iter().enumerate() {
        let reg_res = block_on_ready(svc.register_server(
            RegisterServerRequest {
                name: format!("BadEp-{idx}"),
                visibility: ServerVisibility::Public,
                max_players: 6,
                password: None,
                endpoint: ep.clone(),
                protocol_version: PROTOCOL_VERSION,
            },
            &format!("203.0.113.{idx}"),
            kv.now(),
        ))?;
        assert!(matches!(reg_res, Err(WorkerError::BadRequest(_))));

        let off_req = OfficialHeartbeatRequest {
            id: "off_eu_main".to_owned(),
            name: "Official EU".to_owned(),
            current_players: 0,
            max_players: 12,
            active_sessions: 0,
            status: ServerStatus::Online,
            endpoint: IrohEndpointInfo {
                relay_only: true,
                ..ep.clone()
            },
            protocol_version: PROTOCOL_VERSION,
        };
        assert!(matches!(
            off_req.validate(),
            Err(WorkerError::BadRequest(_))
        ));
    }

    // Also verify invalid endpoint updates are rejected on heartbeat.
    let valid_reg = block_on_ready(svc.register_server(
        RegisterServerRequest {
            name: "ValidHost".to_owned(),
            visibility: ServerVisibility::Public,
            max_players: 6,
            password: None,
            endpoint: valid_endpoint('a', false),
            protocol_version: PROTOCOL_VERSION,
        },
        "203.0.113.200",
        kv.now(),
    ))??;
    let auth = format!("Bearer {}", valid_reg.host_token);
    let bad_hb = block_on_ready(svc.heartbeat_server(
        &valid_reg.server_id,
        Some(&auth),
        HeartbeatRequest {
            current_players: 1,
            status: ServerStatus::Online,
            endpoint: Some(bad_endpoints[0].clone()),
        },
        kv.now(),
    ))?;
    assert!(matches!(bad_hb, Err(WorkerError::BadRequest(_))));
    Ok(())
}

#[test]
fn enforces_registration_heartbeat_and_public_list_rate_limits() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    // Registration rate limit: 5 per minute per IP.
    let mut last_reg = None;
    for idx in 0..RateLimitPolicy::register_per_ip().max_requests {
        let reg = block_on_ready(svc.register_server(
            RegisterServerRequest {
                name: format!("RateRoom-{idx}"),
                visibility: ServerVisibility::Public,
                max_players: 6,
                password: None,
                endpoint: valid_endpoint('b', false),
                protocol_version: PROTOCOL_VERSION,
            },
            "198.51.100.5",
            kv.now(),
        ))??;
        last_reg = Some(reg);
    }
    let blocked_reg = block_on_ready(svc.register_server(
        RegisterServerRequest {
            name: "RateRoom-Overflow".to_owned(),
            visibility: ServerVisibility::Public,
            max_players: 6,
            password: None,
            endpoint: valid_endpoint('c', false),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.5",
        kv.now(),
    ))?;
    assert_rate_limited(&blocked_reg)?;

    // Heartbeat rate limit: 4 per minute per server.
    let target = last_reg.ok_or("expected at least one registered server")?;
    let auth = format!("Bearer {}", target.host_token);
    for count in 0..RateLimitPolicy::heartbeat_per_server().max_requests {
        block_on_ready(svc.heartbeat_server(
            &target.server_id,
            Some(&auth),
            HeartbeatRequest {
                current_players: u16::try_from(count).unwrap_or(0),
                status: ServerStatus::Online,
                endpoint: None,
            },
            kv.now(),
        ))??;
    }
    let blocked_hb = block_on_ready(svc.heartbeat_server(
        &target.server_id,
        Some(&auth),
        HeartbeatRequest {
            current_players: 1,
            status: ServerStatus::Online,
            endpoint: None,
        },
        kv.now(),
    ))?;
    assert_rate_limited(&blocked_hb)?;

    // Public list rate limit: 30 per minute per IP.
    for _ in 0..RateLimitPolicy::public_list_per_ip().max_requests {
        block_on_ready(svc.list_public_servers("192.0.2.44", kv.now()))??;
    }
    let blocked_list = block_on_ready(svc.list_public_servers("192.0.2.44", kv.now()))?;
    assert_rate_limited(&blocked_list)?;
    Ok(())
}

#[test]
fn blocks_heartbeat_hijacking_and_cross_server_deregistration() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    let host_a = block_on_ready(svc.register_server(
        RegisterServerRequest {
            name: "HostAlpha".to_owned(),
            visibility: ServerVisibility::Public,
            max_players: 6,
            password: None,
            endpoint: valid_endpoint('1', false),
            protocol_version: PROTOCOL_VERSION,
        },
        "203.0.113.1",
        kv.now(),
    ))??;
    let host_b = block_on_ready(svc.register_server(
        RegisterServerRequest {
            name: "HostBeta".to_owned(),
            visibility: ServerVisibility::Private,
            max_players: 6,
            password: Some("BetaPassword!".to_owned()),
            endpoint: valid_endpoint('2', false),
            protocol_version: PROTOCOL_VERSION,
        },
        "203.0.113.2",
        kv.now(),
    ))??;

    let forged_for_b = sign_host_token(
        OTHER_SECRET,
        &host_b.server_id,
        kv.now(),
        DEFAULT_HOST_TOKEN_TTL_SECS,
        false,
    )?;
    let auth_a = format!("Bearer {}", host_a.host_token);
    let auth_forged = format!("Bearer {forged_for_b}");

    for auth in [&auth_a, &auth_forged] {
        let hijack_hb = block_on_ready(svc.heartbeat_server(
            &host_b.server_id,
            Some(auth),
            HeartbeatRequest {
                current_players: 6,
                status: ServerStatus::Maintenance,
                endpoint: None,
            },
            kv.now(),
        ))?;
        assert!(matches!(hijack_hb, Err(WorkerError::Unauthorized(_))));

        let hijack_del =
            block_on_ready(svc.deregister_server(&host_b.server_id, Some(auth), kv.now()))?;
        assert!(matches!(hijack_del, Err(WorkerError::Unauthorized(_))));
    }

    // Host B remains intact and joinable with its original password.
    let joined = block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "HostBeta".to_owned(),
            password: "BetaPassword!".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.88",
        kv.now(),
    ))??;
    assert_eq!(joined.server_id, host_b.server_id);
    assert_eq!(joined.current_players, 0);
    Ok(())
}

#[test]
fn enforces_payload_size_and_protocol_version_guards() -> TestResult {
    assert_eq!(MAX_JSON_BODY_BYTES, 16 * 1024);
    let too_large = WorkerError::PayloadTooLarge("body exceeds 16384 bytes".to_owned());
    assert_eq!(too_large.status_code(), 413);
    assert_eq!(too_large.to_api_error().code, ApiErrorCode::InvalidRequest);

    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    let bad_reg = block_on_ready(svc.register_server(
        RegisterServerRequest {
            name: "ProtoOld".to_owned(),
            visibility: ServerVisibility::Public,
            max_players: 6,
            password: None,
            endpoint: valid_endpoint('d', false),
            protocol_version: PROTOCOL_VERSION + 1,
        },
        "203.0.113.50",
        kv.now(),
    ))?;
    assert!(matches!(bad_reg, Err(WorkerError::ProtocolMismatch { .. })));

    let bad_join = block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "Anything".to_owned(),
            password: "SomePassword".to_owned(),
            protocol_version: PROTOCOL_VERSION + 1,
        },
        "203.0.113.51",
        kv.now(),
    ))?;
    assert!(matches!(
        bad_join,
        Err(WorkerError::ProtocolMismatch { .. })
    ));

    let bad_official = OfficialHeartbeatRequest {
        id: "off_eu_main".to_owned(),
        name: "Official EU".to_owned(),
        current_players: 0,
        max_players: 12,
        active_sessions: 0,
        status: ServerStatus::Online,
        endpoint: valid_endpoint('e', true),
        protocol_version: PROTOCOL_VERSION + 1,
    };
    assert!(matches!(
        bad_official.validate(),
        Err(WorkerError::ProtocolMismatch { .. })
    ));
    Ok(())
}

#[test]
fn end_to_end_unified_directory_with_official_and_community_and_ttl() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());
    let mut official_state = OfficialRegistryState::default();

    official_state.upsert_heartbeat(
        OfficialHeartbeatRequest {
            id: "off_eu_main".to_owned(),
            name: "Official Rivals EU".to_owned(),
            current_players: 4,
            max_players: 12,
            active_sessions: 1,
            status: ServerStatus::Online,
            endpoint: valid_endpoint('f', true),
            protocol_version: PROTOCOL_VERSION,
        },
        kv.now(),
    )?;
    block_on_ready(svc.register_server(
        RegisterServerRequest {
            name: "Community Drift".to_owned(),
            visibility: ServerVisibility::Public,
            max_players: 6,
            password: None,
            endpoint: valid_endpoint('a', false),
            protocol_version: PROTOCOL_VERSION,
        },
        "203.0.113.60",
        kv.now(),
    ))??;
    block_on_ready(svc.register_server(
        RegisterServerRequest {
            name: "HiddenSquad".to_owned(),
            visibility: ServerVisibility::Private,
            max_players: 4,
            password: Some("SquadPass!2026".to_owned()),
            endpoint: valid_endpoint('b', false),
            protocol_version: PROTOCOL_VERSION,
        },
        "203.0.113.61",
        kv.now(),
    ))??;

    // Unified list puts official relay-only first and never leaks the private room.
    let community = block_on_ready(svc.list_public_servers("198.51.100.70", kv.now()))??;
    let merged = merge_with_community_servers(
        official_state.list_active_entries(kv.now()),
        community.servers,
    );
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].id, "off_eu_main");
    assert!(merged[0].official);
    assert!(merged[0].endpoint.relay_only);
    assert_eq!(merged[1].name, "Community Drift");

    // Private lookup works with valid password and triggers 429 on repeated wrong attempts.
    block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "HiddenSquad".to_owned(),
            password: "SquadPass!2026".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.71",
        kv.now(),
    ))??;
    for _ in 0..5 {
        let _ = block_on_ready(svc.join_private_server(
            JoinPrivateRequest {
                server_name: "HiddenSquad".to_owned(),
                password: "WrongGuess".to_owned(),
                protocol_version: PROTOCOL_VERSION,
            },
            "198.51.100.72",
            kv.now(),
        ))?;
    }
    let brute = block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "HiddenSquad".to_owned(),
            password: "WrongGuess".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.72",
        kv.now(),
    ))?;
    assert_rate_limited(&brute)?;

    // Advancing past TTL (150s) expires both official and community entries cleanly.
    kv.advance(DIRECTORY_TTL_SECS);
    official_state.prune_expired(kv.now());
    let community_expired = block_on_ready(svc.list_public_servers("198.51.100.70", kv.now()))??;
    let merged_expired = merge_with_community_servers(
        official_state.list_active_entries(kv.now()),
        community_expired.servers,
    );
    assert_eq!(merged_expired, []);
    Ok(())
}

fn assert_rate_limited<T>(res: &Result<T, WorkerError>) -> TestResult {
    let Err(err) = res else {
        return Err("expected WorkerError::RateLimited (429)".into());
    };
    assert_eq!(err.status_code(), 429);
    assert_eq!(err.to_api_error().code, ApiErrorCode::RateLimited);
    let retry = err.retry_after_secs().ok_or("missing retry_after_secs")?;
    assert!(retry > 0);
    Ok(())
}
