//! Native contract tests for the Worker `/api/v1` router, protocol version
//! validation, centralized error mapping, and security headers.

use rr_api_types::{ApiError, ApiErrorCode, HealthResponse, PROTOCOL_VERSION, ValidationError};
use rr_worker::http::{
    RouteTarget, SECURITY_HEADERS, WorkerError, match_route, validate_protocol_header,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn matches_all_v1_directory_routes_and_disambiguates_private_join() -> TestResult {
    assert_eq!(match_route("GET", "/api/v1/health")?, RouteTarget::Health);
    assert_eq!(
        match_route("get", "/api/v1/servers/public")?,
        RouteTarget::ListPublicServers
    );
    assert_eq!(
        match_route("POST", "/api/v1/servers")?,
        RouteTarget::RegisterServer
    );
    assert_eq!(
        match_route("POST", "/api/v1/servers/private/join")?,
        RouteTarget::JoinPrivateServer
    );
    assert_eq!(
        match_route("POST", "/api/v1/servers/srv-alpha_01/heartbeat")?,
        RouteTarget::Heartbeat {
            server_id: "srv-alpha_01".to_owned(),
        }
    );
    assert_eq!(
        match_route("DELETE", "/api/v1/servers/srv-alpha_01")?,
        RouteTarget::DeregisterServer {
            server_id: "srv-alpha_01".to_owned(),
        }
    );
    assert_eq!(
        match_route("POST", "/api/v1/official/heartbeat")?,
        RouteTarget::OfficialHeartbeat
    );
    assert_eq!(
        match_route("DELETE", "/api/v1/official/servers/off_eu_main")?,
        RouteTarget::OfficialDeregister {
            server_id: "off_eu_main".to_owned(),
        }
    );
    Ok(())
}

#[test]
fn normalizes_trailing_slash_and_rejects_wrong_method_unknown_or_bad_id() {
    assert_eq!(
        match_route("GET", "/api/v1/health/"),
        Ok(RouteTarget::Health)
    );
    assert_eq!(
        match_route("POST", "/api/v1/servers/public/"),
        Err(WorkerError::MethodNotAllowed(
            "method POST not allowed for /api/v1/servers/public".to_owned()
        ))
    );
    assert_eq!(
        match_route("POST", "/api/v1/health"),
        Err(WorkerError::MethodNotAllowed(
            "method POST not allowed for /api/v1/health".to_owned()
        ))
    );
    assert_eq!(
        match_route("GET", "/api/v1/servers/srv-1/heartbeat"),
        Err(WorkerError::MethodNotAllowed(
            "method GET not allowed for /api/v1/servers/srv-1/heartbeat".to_owned()
        ))
    );
    assert_eq!(
        match_route("GET", "/api/v1/servers/srv-1"),
        Err(WorkerError::MethodNotAllowed(
            "method GET not allowed for /api/v1/servers/srv-1".to_owned()
        ))
    );
    assert_eq!(
        match_route("GET", "/api/v1/official/heartbeat"),
        Err(WorkerError::MethodNotAllowed(
            "method GET not allowed for /api/v1/official/heartbeat".to_owned()
        ))
    );
    assert_eq!(
        match_route("POST", "/api/v1/official/servers/off_eu_main"),
        Err(WorkerError::MethodNotAllowed(
            "method POST not allowed for /api/v1/official/servers/off_eu_main".to_owned()
        ))
    );

    assert!(matches!(
        match_route("GET", "/api/v1/unknown"),
        Err(WorkerError::NotFound(_))
    ));
    assert!(matches!(
        match_route("GET", "/"),
        Err(WorkerError::NotFound(_))
    ));
    assert!(matches!(
        match_route("DELETE", "/api/v1/servers/bad$id"),
        Err(WorkerError::BadRequest(_))
    ));
    assert!(matches!(
        match_route(
            "POST",
            &format!("/api/v1/servers/{}/heartbeat", "a".repeat(65))
        ),
        Err(WorkerError::BadRequest(_))
    ));
}

#[test]
fn validates_optional_protocol_version_header() {
    assert_eq!(validate_protocol_header(None), Ok(()));
    assert_eq!(
        validate_protocol_header(Some(&PROTOCOL_VERSION.to_string())),
        Ok(())
    );
    assert_eq!(validate_protocol_header(Some(" 1 ")), Ok(()));

    assert_eq!(
        validate_protocol_header(Some("2")),
        Err(WorkerError::ProtocolMismatch {
            expected: PROTOCOL_VERSION,
            got: 2,
        })
    );
    assert!(matches!(
        validate_protocol_header(Some("abc")),
        Err(WorkerError::BadRequest(_))
    ));
    assert!(matches!(
        validate_protocol_header(Some("   ")),
        Err(WorkerError::BadRequest(_))
    ));
}

#[test]
fn maps_worker_errors_and_redacts_internal_details() -> TestResult {
    let rate_limited = WorkerError::RateLimited {
        message: "too many attempts".to_owned(),
        retry_after_secs: 30,
    };
    assert_eq!(rate_limited.status_code(), 429);
    assert_eq!(rate_limited.retry_after_secs(), Some(30));
    let rl_json = serde_json::to_string(&rate_limited.to_api_error())?;
    let rl_decoded: ApiError = serde_json::from_str(&rl_json)?;
    assert_eq!(rl_decoded.code, ApiErrorCode::RateLimited);
    assert_eq!(rl_decoded.retry_after_secs, Some(30));

    let internal = WorkerError::Internal("secret-db-token-123".to_owned());
    assert_eq!(internal.status_code(), 500);
    let internal_api = internal.to_api_error();
    assert_eq!(internal_api.code, ApiErrorCode::InternalError);
    assert_eq!(internal_api.message, "internal server error");
    assert!(!internal_api.message.contains("secret-db-token-123"));

    let mismatch = WorkerError::from(ValidationError::UnsupportedProtocolVersion {
        expected: PROTOCOL_VERSION,
        got: 99,
    });
    assert_eq!(mismatch.status_code(), 426);
    assert_eq!(mismatch.to_api_error().code, ApiErrorCode::ProtocolMismatch);

    let invalid = WorkerError::from(ValidationError::InvalidServerName);
    assert_eq!(invalid.status_code(), 400);
    assert_eq!(invalid.to_api_error().code, ApiErrorCode::InvalidRequest);
    Ok(())
}

#[test]
fn health_payload_and_security_headers_match_contract() -> TestResult {
    let health = HealthResponse::ok();
    let encoded = serde_json::to_value(&health)?;
    assert_eq!(encoded["status"], "ok");
    assert_eq!(encoded["api_version"], "v1");
    assert_eq!(encoded["protocol_version"], PROTOCOL_VERSION);

    let header_names: Vec<&str> = SECURITY_HEADERS.iter().map(|&(k, _)| k).collect();
    for expected in [
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "cache-control",
        "content-security-policy",
        "strict-transport-security",
    ] {
        assert!(
            header_names.contains(&expected),
            "missing header: {expected}"
        );
    }
    Ok(())
}
