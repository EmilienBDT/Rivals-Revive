//! Contract, validation, and secret-redaction tests for `rr-api-types`.

use std::error::Error;

use rr_api_types::{
    ApiError, ApiErrorCode, DEFAULT_MAX_PLAYERS, DIRECTORY_TTL_SECS, HealthResponse,
    HeartbeatRequest, HeartbeatResponse, IROH_ALPN_STR, IrohEndpointInfo, JoinPrivateRequest,
    JoinResponse, MAX_CONFIGURABLE_SERVER_PLAYERS, MAX_PLAYER_NAME_LEN, PROTOCOL_VERSION,
    PublicServersResponse, RegisterServerRequest, RegisterServerResponse, SESSION_MAX_PLAYERS,
    ServerEntry, ServerStatus, ServerVisibility, ValidationError, WORKER_HEARTBEAT_INTERVAL_SECS,
    exceeds_server_max, is_server_full, sanitize_player_name, validate_max_players,
    validate_password, validate_relay_url, validate_server_name,
};

type TestResult = Result<(), Box<dyn Error>>;

fn sample_endpoint(relay_only: bool) -> IrohEndpointInfo {
    IrohEndpointInfo {
        endpoint_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        relay_url: Some("https://relay.example.com".to_string()),
        relay_only,
        alpn: IROH_ALPN_STR.to_string(),
    }
}

#[test]
fn health_response_roundtrip() -> TestResult {
    let payload = HealthResponse::ok();
    let json = serde_json::to_string(&payload)?;
    let decoded: HealthResponse = serde_json::from_str(&json)?;
    assert_eq!(decoded, payload);
    assert_eq!(decoded.status, "ok");
    assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
    Ok(())
}

#[test]
fn public_and_private_registration_roundtrip_and_validation() -> TestResult {
    let public_req = RegisterServerRequest {
        name: "Redview EU Official".to_string(),
        visibility: ServerVisibility::Public,
        max_players: DEFAULT_MAX_PLAYERS,
        password: None,
        endpoint: sample_endpoint(true),
        protocol_version: PROTOCOL_VERSION,
    };
    public_req.validate()?;
    let json = serde_json::to_string(&public_req)?;
    assert!(!json.contains("password"));
    let decoded: RegisterServerRequest = serde_json::from_str(&json)?;
    assert_eq!(decoded, public_req);

    let mut invalid_public = public_req.clone();
    invalid_public.password = Some("unexpected".to_string());
    assert_eq!(
        invalid_public.validate(),
        Err(ValidationError::UnexpectedPasswordForPublicServer)
    );

    let private_req = RegisterServerRequest {
        name: "Friends Night".to_string(),
        visibility: ServerVisibility::Private,
        max_players: 12,
        password: Some("super-secret-pass".to_string()),
        endpoint: sample_endpoint(false),
        protocol_version: PROTOCOL_VERSION,
    };
    private_req.validate()?;
    let debug = format!("{private_req:?}");
    assert!(!debug.contains("super-secret-pass"));
    assert!(debug.contains("[REDACTED]"));

    let mut missing_pwd = private_req.clone();
    missing_pwd.password = None;
    assert_eq!(
        missing_pwd.validate(),
        Err(ValidationError::MissingPasswordForPrivateServer)
    );

    let mut bad_proto = private_req;
    bad_proto.protocol_version = PROTOCOL_VERSION + 1;
    assert_eq!(
        bad_proto.validate(),
        Err(ValidationError::UnsupportedProtocolVersion {
            expected: PROTOCOL_VERSION,
            got: PROTOCOL_VERSION + 1,
        })
    );
    Ok(())
}

#[test]
fn register_response_redacts_host_token_in_debug() -> TestResult {
    let res = RegisterServerResponse {
        server_id: "srv_01".to_string(),
        host_token: "hmac_secret_token_value".to_string(),
        heartbeat_interval_secs: WORKER_HEARTBEAT_INTERVAL_SECS,
        ttl_secs: DIRECTORY_TTL_SECS,
    };
    let debug = format!("{res:?}");
    assert!(!debug.contains("hmac_secret_token_value"));
    assert!(debug.contains("[REDACTED]"));

    let json = serde_json::to_string(&res)?;
    let decoded: RegisterServerResponse = serde_json::from_str(&json)?;
    assert_eq!(decoded, res);
    Ok(())
}

#[test]
fn directory_entries_heartbeat_and_join_roundtrip() -> TestResult {
    let entry = ServerEntry {
        id: "srv_official".to_string(),
        name: "Official AllDrive".to_string(),
        visibility: ServerVisibility::Public,
        official: true,
        current_players: 3,
        max_players: 6,
        status: ServerStatus::Online,
        endpoint: sample_endpoint(true),
        protocol_version: PROTOCOL_VERSION,
        updated_at_unix: 1_797_966_000,
    };
    entry.validate()?;

    let mut overfull = entry.clone();
    overfull.current_players = 7;
    assert_eq!(
        overfull.validate(),
        Err(ValidationError::CurrentPlayersExceedsMax { current: 7, max: 6 })
    );

    let unlimited = ServerEntry {
        current_players: 24,
        max_players: DEFAULT_MAX_PLAYERS,
        ..entry.clone()
    };
    assert_eq!(DEFAULT_MAX_PLAYERS, 0);
    assert_eq!(SESSION_MAX_PLAYERS, 6);
    unlimited.validate()?;
    assert!(!is_server_full(24, 0));
    assert!(!exceeds_server_max(24, 0));
    assert!(is_server_full(6, 6));
    assert!(exceeds_server_max(7, 6));

    let list = PublicServersResponse {
        servers: vec![entry.clone()],
        server_time_unix: 1_797_966_010,
    };
    let list_json = serde_json::to_string(&list)?;
    let list_decoded: PublicServersResponse = serde_json::from_str(&list_json)?;
    assert_eq!(list_decoded, list);

    let heartbeat_request = HeartbeatRequest {
        current_players: 4,
        status: ServerStatus::Online,
        endpoint: None,
    };
    heartbeat_request.validate()?;
    let hb_json = serde_json::to_string(&heartbeat_request)?;
    assert!(!hb_json.contains("endpoint"));
    let hb_decoded: HeartbeatRequest = serde_json::from_str(&hb_json)?;
    assert_eq!(hb_decoded, heartbeat_request);

    let hb_ok_max = HeartbeatRequest {
        current_players: MAX_CONFIGURABLE_SERVER_PLAYERS,
        status: ServerStatus::Online,
        endpoint: None,
    };
    hb_ok_max.validate()?;
    let overflow_hb = r#"{"current_players":65536,"status":"online"}"#;
    assert!(serde_json::from_str::<HeartbeatRequest>(overflow_hb).is_err());

    let heartbeat_reply = HeartbeatResponse {
        ok: true,
        next_ttl_secs: DIRECTORY_TTL_SECS,
    };
    let hb_res_decoded: HeartbeatResponse =
        serde_json::from_str(&serde_json::to_string(&heartbeat_reply)?)?;
    assert_eq!(hb_res_decoded, heartbeat_reply);

    let private_join = JoinPrivateRequest {
        server_name: "Friends Night".to_string(),
        password: "hidden-password".to_string(),
        protocol_version: PROTOCOL_VERSION,
    };
    private_join.validate()?;
    let join_debug = format!("{private_join:?}");
    assert!(!join_debug.contains("hidden-password"));
    assert!(join_debug.contains("[REDACTED]"));

    let join_reply = JoinResponse {
        server_id: entry.id,
        server_name: entry.name,
        visibility: entry.visibility,
        current_players: entry.current_players,
        max_players: entry.max_players,
        endpoint: entry.endpoint,
        protocol_version: entry.protocol_version,
    };
    let join_res_decoded: JoinResponse =
        serde_json::from_str(&serde_json::to_string(&join_reply)?)?;
    assert_eq!(join_res_decoded, join_reply);
    Ok(())
}

#[test]
fn api_error_serialization_uses_snake_case() -> TestResult {
    let banned = ApiError::new(
        ApiErrorCode::Banned,
        "EA account is banned from this server",
    );
    let banned_json = serde_json::to_string(&banned)?;
    assert!(banned_json.contains(r#""code":"banned""#));
    assert!(!banned_json.contains("retry_after_secs"));
    let decoded_banned: ApiError = serde_json::from_str(&banned_json)?;
    assert_eq!(decoded_banned, banned);

    let limited = ApiError::rate_limited("Too many attempts", 30);
    let limited_json = serde_json::to_string(&limited)?;
    assert!(limited_json.contains(r#""code":"rate_limited""#));
    assert!(limited_json.contains(r#""retry_after_secs":30"#));
    let decoded_limited: ApiError = serde_json::from_str(&limited_json)?;
    assert_eq!(decoded_limited, limited);
    Ok(())
}

#[test]
fn validation_bounds_and_sanitization() -> TestResult {
    assert_eq!(
        validate_server_name("ab"),
        Err(ValidationError::InvalidServerName)
    );
    assert_eq!(
        validate_server_name(&"a".repeat(49)),
        Err(ValidationError::InvalidServerName)
    );
    assert_eq!(
        validate_server_name("Bad\nName"),
        Err(ValidationError::InvalidServerName)
    );
    assert_eq!(
        validate_server_name("Café"),
        Err(ValidationError::InvalidServerName)
    );
    validate_server_name("  EU Drift Club  ")?;

    assert_eq!(MAX_CONFIGURABLE_SERVER_PLAYERS, u16::MAX);
    validate_max_players(0)?;
    validate_max_players(1)?;
    validate_max_players(u16::MAX)?;
    let overflow_reg = r#"{
        "name": "Overflow",
        "visibility": "public",
        "max_players": 65536,
        "endpoint": {
            "endpoint_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "relay_only": false,
            "alpn": "rivals-revive/1"
        },
        "protocol_version": 1
    }"#;
    assert!(serde_json::from_str::<RegisterServerRequest>(overflow_reg).is_err());

    assert_eq!(
        validate_password("123"),
        Err(ValidationError::InvalidPassword)
    );
    assert_eq!(
        validate_password("    "),
        Err(ValidationError::InvalidPassword)
    );
    assert_eq!(
        validate_password("bad\0pwd"),
        Err(ValidationError::InvalidPassword)
    );
    validate_password("good-pass")?;

    let mut bad_ep = sample_endpoint(false);
    bad_ep.endpoint_id = "not-hex".to_string();
    assert_eq!(bad_ep.validate(), Err(ValidationError::InvalidEndpointId));

    bad_ep = sample_endpoint(false);
    bad_ep.alpn = "wrong/1".to_string();
    assert_eq!(bad_ep.validate(), Err(ValidationError::InvalidAlpn));

    assert_eq!(
        validate_relay_url("http://relay.example.com"),
        Err(ValidationError::InvalidRelayUrl)
    );
    assert_eq!(
        validate_relay_url("https://relay.example.com/with space"),
        Err(ValidationError::InvalidRelayUrl)
    );
    validate_relay_url("https://relay.example.com")?;

    assert_eq!(sanitize_player_name("  Émilien Łódź  ")?, "Emilien Lodz");
    assert_eq!(
        sanitize_player_name(&"X".repeat(50))?.len(),
        MAX_PLAYER_NAME_LEN
    );
    assert_eq!(
        sanitize_player_name("🚗🏁"),
        Err(ValidationError::InvalidPlayerName)
    );
    assert_eq!(
        sanitize_player_name("   "),
        Err(ValidationError::InvalidPlayerName)
    );
    Ok(())
}
