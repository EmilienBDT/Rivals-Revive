//! Native integration tests for the online server directory: registration,
//! 1-minute heartbeat TTL renewal & expiration, strict public/private isolation,
//! private password verification, and server-bound host token enforcement.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use rr_api_types::{
    DIRECTORY_TTL_SECS, HeartbeatRequest, IROH_ALPN_STR, IrohEndpointInfo, JoinPrivateRequest,
    PROTOCOL_VERSION, RegisterServerRequest, ServerStatus, ServerVisibility,
    WORKER_HEARTBEAT_INTERVAL_SECS,
};
use rr_worker::auth::{DEFAULT_HOST_TOKEN_TTL_SECS, WasmArgon2Params, sign_host_token};
use rr_worker::directory::{DirectoryService, MemoryDirectoryKv};
use rr_worker::http::WorkerError;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TEST_SECRET: &str = "rivals-revive-directory-test-secret-32-bytes-plus";
const OTHER_SECRET: &str = "rivals-revive-different-secret-32-bytes-minimum!!";

/// Minimal panic-free poll helper for always-ready in-memory futures.
fn block_on_ready<F: Future>(future: F) -> Result<F::Output, Box<dyn std::error::Error>> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pin!(future).poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => Err("in-memory future unexpectedly yielded Pending".into()),
    }
}

fn sample_endpoint(seed: char) -> IrohEndpointInfo {
    IrohEndpointInfo {
        endpoint_id: std::iter::repeat_n(seed, 64).collect(),
        relay_url: Some("https://relay.example.com".to_owned()),
        relay_only: false,
        alpn: IROH_ALPN_STR.to_owned(),
    }
}

fn make_public_req(name: &str, max_players: u16, seed: char) -> RegisterServerRequest {
    RegisterServerRequest {
        name: name.to_owned(),
        visibility: ServerVisibility::Public,
        max_players,
        password: None,
        endpoint: sample_endpoint(seed),
        protocol_version: PROTOCOL_VERSION,
    }
}

fn make_private_req(
    name: &str,
    password: &str,
    max_players: u16,
    seed: char,
) -> RegisterServerRequest {
    RegisterServerRequest {
        name: name.to_owned(),
        visibility: ServerVisibility::Private,
        max_players,
        password: Some(password.to_owned()),
        endpoint: sample_endpoint(seed),
        protocol_version: PROTOCOL_VERSION,
    }
}

#[test]
fn public_server_register_list_heartbeat_conflict_and_deregister() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    let reg = block_on_ready(svc.register_server(
        make_public_req("AllDrive EU", 6, 'a'),
        "203.0.113.10",
        kv.now(),
    ))??;
    assert!(reg.server_id.starts_with("pub_"));
    assert_eq!(reg.heartbeat_interval_secs, WORKER_HEARTBEAT_INTERVAL_SECS);
    assert_eq!(reg.ttl_secs, DIRECTORY_TTL_SECS);

    // Case-insensitive duplicate active name must be rejected with 409 Conflict.
    let dup = block_on_ready(svc.register_server(
        make_public_req("alldrive eu", 6, 'b'),
        "203.0.113.11",
        kv.now(),
    ))?;
    assert!(matches!(dup, Err(WorkerError::Conflict(_))));

    // Public list includes the active server with expected metadata.
    let list = block_on_ready(svc.list_public_servers("198.51.100.1", kv.now()))??;
    assert_eq!(list.servers.len(), 1);
    assert_eq!(list.servers[0].id, reg.server_id);
    assert_eq!(list.servers[0].current_players, 0);
    assert_eq!(list.servers[0].status, ServerStatus::Online);

    // Heartbeat updates player count, auto-promotes Online -> Full, and updates endpoint.
    kv.advance(60);
    let auth = format!("Bearer {}", reg.host_token);
    let hb = block_on_ready(svc.heartbeat_server(
        &reg.server_id,
        Some(&auth),
        HeartbeatRequest {
            current_players: 6,
            status: ServerStatus::Online,
            endpoint: Some(sample_endpoint('c')),
        },
        kv.now(),
    ))??;
    assert!(hb.ok);
    assert_eq!(hb.next_ttl_secs, DIRECTORY_TTL_SECS);

    let list_after = block_on_ready(svc.list_public_servers("198.51.100.1", kv.now()))??;
    assert_eq!(list_after.servers[0].current_players, 6);
    assert_eq!(list_after.servers[0].status, ServerStatus::Full);
    assert_eq!(
        list_after.servers[0].endpoint.endpoint_id,
        sample_endpoint('c').endpoint_id
    );

    // Player count exceeding registered max_players is rejected.
    let over = block_on_ready(svc.heartbeat_server(
        &reg.server_id,
        Some(&auth),
        HeartbeatRequest {
            current_players: 7,
            status: ServerStatus::Online,
            endpoint: None,
        },
        kv.now(),
    ))?;
    assert!(matches!(over, Err(WorkerError::BadRequest(_))));

    // Clean deregistration removes entry and frees the name immediately.
    block_on_ready(svc.deregister_server(&reg.server_id, Some(&auth), kv.now()))??;
    let empty = block_on_ready(svc.list_public_servers("198.51.100.1", kv.now()))??;
    assert_eq!(empty.servers, []);

    let reused = block_on_ready(svc.register_server(
        make_public_req("AllDrive EU", 0, 'd'),
        "203.0.113.12",
        kv.now(),
    ))??;
    assert_ne!(reused.server_id, reg.server_id);

    // Unlimited server (max_players = 0) accepts > 6 players while staying Online.
    let reused_auth = format!("Bearer {}", reused.host_token);
    block_on_ready(svc.heartbeat_server(
        &reused.server_id,
        Some(&reused_auth),
        HeartbeatRequest {
            current_players: 18,
            status: ServerStatus::Online,
            endpoint: None,
        },
        kv.now(),
    ))??;
    let list_unlimited = block_on_ready(svc.list_public_servers("198.51.100.1", kv.now()))??;
    assert_eq!(list_unlimited.servers[0].current_players, 18);
    assert_eq!(list_unlimited.servers[0].max_players, 0);
    assert_eq!(list_unlimited.servers[0].status, ServerStatus::Online);
    Ok(())
}

#[test]
fn strict_public_private_isolation_and_private_join_security() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    let pub_reg = block_on_ready(svc.register_server(
        make_public_req("PublicLounge", 6, 'a'),
        "203.0.113.1",
        kv.now(),
    ))??;
    let prv_reg = block_on_ready(svc.register_server(
        make_private_req("SecretCrewRoom", "SuperSecret!9", 2, 'b'),
        "203.0.113.2",
        kv.now(),
    ))??;
    assert!(prv_reg.server_id.starts_with("prv_"));

    // Public list must NEVER leak the private server.
    let list = block_on_ready(svc.list_public_servers("198.51.100.5", kv.now()))??;
    assert_eq!(list.servers.len(), 1);
    assert_eq!(list.servers[0].id, pub_reg.server_id);

    // No KV key may contain the private server name, and no KV value may contain plaintext password.
    for key in kv.keys() {
        assert!(!key.to_ascii_lowercase().contains("secretcrewroom"));
    }
    for value in kv.values() {
        assert!(!value.contains("SuperSecret!9"));
    }

    // Wrong password returns 403 InvalidPassword.
    let wrong = block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "SecretCrewRoom".to_owned(),
            password: "WrongPassword".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.10",
        kv.now(),
    ))?;
    assert!(matches!(wrong, Err(WorkerError::InvalidPassword(_))));

    // Right password (case-insensitive name lookup) returns the host iroh endpoint.
    let joined = block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "secretcrewroom".to_owned(),
            password: "SuperSecret!9".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.10",
        kv.now(),
    ))??;
    assert_eq!(joined.server_id, prv_reg.server_id);
    assert_eq!(
        joined.endpoint.endpoint_id,
        sample_endpoint('b').endpoint_id
    );

    // Attempting to join a public server or unknown server via private endpoint returns 404.
    let join_pub = block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "PublicLounge".to_owned(),
            password: "WhateverPassword".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.11",
        kv.now(),
    ))?;
    assert!(matches!(join_pub, Err(WorkerError::NotFound(_))));

    // Full private server returns 409 ServerFull after valid password verification.
    let prv_auth = format!("Bearer {}", prv_reg.host_token);
    block_on_ready(svc.heartbeat_server(
        &prv_reg.server_id,
        Some(&prv_auth),
        HeartbeatRequest {
            current_players: 2,
            status: ServerStatus::Online,
            endpoint: None,
        },
        kv.now(),
    ))??;
    let full = block_on_ready(svc.join_private_server(
        JoinPrivateRequest {
            server_name: "SecretCrewRoom".to_owned(),
            password: "SuperSecret!9".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        "198.51.100.12",
        kv.now(),
    ))?;
    assert!(matches!(full, Err(WorkerError::ServerFull(_))));

    // Repeated brute-force attempts from the same IP trigger HTTP 429 RateLimited.
    let mut saw_rate_limit = false;
    for _ in 0..5 {
        let res = block_on_ready(svc.join_private_server(
            JoinPrivateRequest {
                server_name: "SecretCrewRoom".to_owned(),
                password: "GuessPassword".to_owned(),
                protocol_version: PROTOCOL_VERSION,
            },
            "198.51.100.10",
            kv.now(),
        ))?;
        if matches!(res, Err(WorkerError::RateLimited { .. })) {
            saw_rate_limit = true;
            break;
        }
    }
    assert!(saw_rate_limit, "expected brute-force attempts to hit 429");
    Ok(())
}

#[test]
fn ttl_expiration_matches_one_minute_heartbeat_cycle() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    let reg = block_on_ready(svc.register_server(
        make_public_req("HeartbeatRoom", 6, 'e'),
        "203.0.113.20",
        kv.now(),
    ))??;
    let auth = format!("Bearer {}", reg.host_token);

    // Survives the 60-second heartbeat cadence and renews to a fresh +150s TTL.
    kv.advance(60);
    assert_eq!(
        block_on_ready(svc.list_public_servers("198.51.100.20", kv.now()))??
            .servers
            .len(),
        1
    );
    block_on_ready(svc.heartbeat_server(
        &reg.server_id,
        Some(&auth),
        HeartbeatRequest {
            current_players: 3,
            status: ServerStatus::Online,
            endpoint: None,
        },
        kv.now(),
    ))??;

    // After 149s without another heartbeat, still alive.
    kv.advance(149);
    assert_eq!(
        block_on_ready(svc.list_public_servers("198.51.100.20", kv.now()))??
            .servers
            .len(),
        1
    );

    // At 150s without heartbeat, expired cleanly.
    kv.advance(1);
    assert_eq!(
        block_on_ready(svc.list_public_servers("198.51.100.20", kv.now()))??.servers,
        []
    );
    let late_hb = block_on_ready(svc.heartbeat_server(
        &reg.server_id,
        Some(&auth),
        HeartbeatRequest {
            current_players: 3,
            status: ServerStatus::Online,
            endpoint: None,
        },
        kv.now(),
    ))?;
    assert!(matches!(late_hb, Err(WorkerError::NotFound(_))));

    // Expired server name is free for re-registration.
    let new_reg = block_on_ready(svc.register_server(
        make_public_req("HeartbeatRoom", 6, 'f'),
        "203.0.113.21",
        kv.now(),
    ))??;
    assert_ne!(new_reg.server_id, reg.server_id);
    Ok(())
}

#[test]
fn heartbeat_and_deregister_require_valid_server_bound_host_token() -> TestResult {
    let kv = MemoryDirectoryKv::new(1_750_000_000);
    let svc = DirectoryService::new(&kv, Some(TEST_SECRET))
        .with_argon2_params(WasmArgon2Params::fast_for_tests());

    let srv_a = block_on_ready(svc.register_server(
        make_public_req("ServerAlpha", 6, '1'),
        "203.0.113.30",
        kv.now(),
    ))??;
    let srv_b = block_on_ready(svc.register_server(
        make_public_req("ServerBeta", 6, '2'),
        "203.0.113.31",
        kv.now(),
    ))??;

    let forged = sign_host_token(
        OTHER_SECRET,
        &srv_a.server_id,
        kv.now(),
        DEFAULT_HOST_TOKEN_TTL_SECS,
        false,
    )?;
    let bad_auths = [
        None,
        Some("Basic not-bearer".to_owned()),
        Some(format!("Bearer {}", srv_b.host_token)),
        Some(format!("Bearer {forged}")),
    ];

    for bad in bad_auths {
        let hb = block_on_ready(svc.heartbeat_server(
            &srv_a.server_id,
            bad.as_deref(),
            HeartbeatRequest {
                current_players: 5,
                status: ServerStatus::Online,
                endpoint: None,
            },
            kv.now(),
        ))?;
        assert!(matches!(hb, Err(WorkerError::Unauthorized(_))));

        let del =
            block_on_ready(svc.deregister_server(&srv_a.server_id, bad.as_deref(), kv.now()))?;
        assert!(matches!(del, Err(WorkerError::Unauthorized(_))));
    }

    // Expired token is also rejected without modifying the server.
    let short_tok = sign_host_token(TEST_SECRET, &srv_a.server_id, kv.now(), 60, false)?;
    kv.advance(61);
    let expired_hb = block_on_ready(svc.heartbeat_server(
        &srv_a.server_id,
        Some(&format!("Bearer {short_tok}")),
        HeartbeatRequest {
            current_players: 5,
            status: ServerStatus::Online,
            endpoint: None,
        },
        kv.now(),
    ))?;
    assert!(matches!(expired_hb, Err(WorkerError::Unauthorized(_))));

    // ServerAlpha remains intact with 0 players.
    let list = block_on_ready(svc.list_public_servers("198.51.100.30", kv.now()))??;
    let alpha = list
        .servers
        .iter()
        .find(|s| s.id == srv_a.server_id)
        .ok_or("ServerAlpha disappeared unexpectedly")?;
    assert_eq!(alpha.current_players, 0);
    Ok(())
}
