//! Native security tests covering WASM-calibrated `Argon2id` password hashing,
//! `HMAC-SHA256` host tokens, official node token verification, and rate limiting.

use rr_api_types::{ApiError, ApiErrorCode};
use rr_worker::auth::{
    DEFAULT_HOST_TOKEN_TTL_SECS, MAX_CLOCK_SKEW_SECS, MemoryRateLimitStore, RateLimitPolicy,
    RateLimitScope, WasmArgon2Params, extract_bearer_token, extract_client_ip, hash_password,
    hash_password_with_params, rate_limit_kv_key, sign_host_token, verify_host_token,
    verify_official_token, verify_password,
};
use rr_worker::http::WorkerError;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TEST_SECRET: &str = "rivals-revive-test-hmac-secret-at-least-32-bytes";
const OTHER_SECRET: &str = "another-completely-different-secret-32-bytes-min";

/// Flips the first character of the final `sep`-delimited Base64 segment so the
/// result stays canonically padded while deterministically altering decoded bits.
fn flip_first_segment_char(s: &str, sep: char) -> Result<String, Box<dyn std::error::Error>> {
    let (prefix, last) = s
        .rsplit_once(sep)
        .ok_or("missing segment separator in encoded string")?;
    let mut chars = last.chars();
    let first = chars.next().ok_or("final segment is empty")?;
    let replacement = if first == 'A' { 'B' } else { 'A' };
    let rest: String = chars.collect();
    Ok(format!("{prefix}{sep}{replacement}{rest}"))
}

#[test]
fn wasm_argon2_calibration_stays_within_cloudflare_budget() -> TestResult {
    let params = WasmArgon2Params::worker_default();
    assert!(params.m_cost_kib <= 4_096);
    assert!(params.m_cost_kib >= 256);
    assert_eq!(params.p_cost, 1);
    assert!(params.t_cost <= 4);
    assert_eq!(params.output_len, 32);

    let hash_a = hash_password("NightRacer#2026")?;
    let hash_b = hash_password("NightRacer#2026")?;
    assert!(hash_a.starts_with("$argon2id$v=19$m=1024,t=2,p=1$"));
    assert_ne!(hash_a, hash_b, "salts must be freshly generated per hash");
    assert!(verify_password("NightRacer#2026", &hash_a)?);
    assert!(verify_password("NightRacer#2026", &hash_b)?);

    // Reject malformed and oversized-memory PHC records (DoS protection).
    assert!(verify_password("NightRacer#2026", "not-a-phc-hash").is_err());
    let oversized = "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    assert!(verify_password("NightRacer#2026", oversized).is_err());
    let bad_lanes = "$argon2id$v=19$m=1024,t=2,p=4$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    assert!(verify_password("NightRacer#2026", bad_lanes).is_err());
    Ok(())
}

#[test]
fn password_verification_rejects_wrong_password_and_invalid_inputs() -> TestResult {
    let params = WasmArgon2Params::fast_for_tests();
    let phc = hash_password_with_params("CorrectHorseBattery", params)?;
    assert!(verify_password("CorrectHorseBattery", &phc)?);
    assert!(!verify_password("WrongHorseBattery", &phc)?);

    // Tamper the first character of the encoded digest (avoids Base64 trailing padding bits)
    // and ensure verification deterministically returns Ok(false).
    let tampered = flip_first_segment_char(&phc, '$')?;
    assert!(!verify_password("CorrectHorseBattery", &tampered)?);

    assert!(matches!(
        hash_password_with_params("   ", params),
        Err(WorkerError::BadRequest(_))
    ));
    assert!(matches!(
        hash_password_with_params("ab", params),
        Err(WorkerError::BadRequest(_))
    ));
    Ok(())
}

#[test]
fn host_token_sign_verify_and_reject_forged_expired_or_wrong_server() -> TestResult {
    let now = 1_750_000_000u64;
    let token = sign_host_token(
        TEST_SECRET,
        "srv-alpha",
        now,
        DEFAULT_HOST_TOKEN_TTL_SECS,
        false,
    )?;
    let claims = verify_host_token(TEST_SECRET, &token, "srv-alpha", now + 60)?;
    assert_eq!(claims.server_id, "srv-alpha");
    assert_eq!(claims.issued_at_unix, now);
    assert_eq!(claims.expires_at_unix, now + DEFAULT_HOST_TOKEN_TTL_SECS);
    assert!(!claims.official);
    assert_eq!(claims.jti.len(), 32);

    // Flip the first character in the signature section (stays canonical Base64).
    let forged_sig = flip_first_segment_char(&token, '.')?;
    assert!(matches!(
        verify_host_token(TEST_SECRET, &forged_sig, "srv-alpha", now),
        Err(WorkerError::Unauthorized(_))
    ));

    // Wrong secret, wrong server ID, expired, and future iat must all be rejected.
    assert!(matches!(
        verify_host_token(OTHER_SECRET, &token, "srv-alpha", now),
        Err(WorkerError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_host_token(TEST_SECRET, &token, "srv-beta", now),
        Err(WorkerError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_host_token(
            TEST_SECRET,
            &token,
            "srv-alpha",
            now + DEFAULT_HOST_TOKEN_TTL_SECS + 1
        ),
        Err(WorkerError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_host_token(
            TEST_SECRET,
            &token,
            "srv-alpha",
            now.saturating_sub(MAX_CLOCK_SKEW_SECS + 10)
        ),
        Err(WorkerError::Unauthorized(_))
    ));

    // Tampered payload claim (swap sid without re-signing).
    let parts: Vec<&str> = token.split('.').collect();
    let tampered_payload = format!("{}.eyJzaWQiOiJzcnYtYmV0YSJ9.{}", parts[0], parts[2]);
    assert!(matches!(
        verify_host_token(TEST_SECRET, &tampered_payload, "srv-beta", now),
        Err(WorkerError::Unauthorized(_))
    ));

    // Weak secret is rejected outright.
    assert!(matches!(
        sign_host_token("too-short", "srv-alpha", now, 60, false),
        Err(WorkerError::Internal(_))
    ));

    // Bearer header extraction.
    assert_eq!(
        extract_bearer_token(Some(&format!("Bearer {token}")))?,
        token
    );
    assert_eq!(
        extract_bearer_token(Some(&format!("bearer {token}")))?,
        token
    );
    assert!(extract_bearer_token(None).is_err());
    assert!(extract_bearer_token(Some("Basic abc")).is_err());
    assert!(extract_bearer_token(Some("Bearer   ")).is_err());
    assert!(extract_bearer_token(Some("Bearer a b")).is_err());

    // Official node token verification.
    assert!(verify_official_token(TEST_SECRET, TEST_SECRET).is_ok());
    assert!(matches!(
        verify_official_token("wrong", TEST_SECRET),
        Err(WorkerError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_official_token(OTHER_SECRET, TEST_SECRET),
        Err(WorkerError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_official_token("short", "short"),
        Err(WorkerError::Internal(_))
    ));
    Ok(())
}

#[test]
fn rate_limiter_triggers_http_429_on_private_join_brute_force_and_recovers() -> TestResult {
    let mut store = MemoryRateLimitStore::new();
    let now = 1_750_000_000u64;

    // 5 attempts from the same IP succeed; the 6th triggers HTTP 429.
    for _ in 0..5 {
        store.check_private_join("203.0.113.10", "CrewPrivate", now)?;
    }
    let blocked = store.check_private_join("203.0.113.10", "CrewPrivate", now);
    let Err(err) = blocked else {
        return Err("expected 6th attempt to be rate-limited".into());
    };
    assert_eq!(err.status_code(), 429);
    assert_eq!(err.retry_after_secs(), Some(60));
    let api_json = serde_json::to_string(&err.to_api_error())?;
    let api_decoded: ApiError = serde_json::from_str(&api_json)?;
    assert_eq!(api_decoded.code, ApiErrorCode::RateLimited);
    assert_eq!(api_decoded.retry_after_secs, Some(60));

    // Distributed attempts against the same server name across distinct IPs hit per-server cap (10).
    let mut server_store = MemoryRateLimitStore::new();
    for idx in 0..10 {
        let ip = format!("198.51.100.{idx}");
        server_store.check_private_join(&ip, "TargetRoom", now)?;
    }
    assert!(matches!(
        server_store.check_private_join("198.51.100.99", "TargetRoom", now),
        Err(WorkerError::RateLimited { .. })
    ));

    // Advancing the clock past the window resets the counter cleanly.
    store.check_private_join("203.0.113.10", "CrewPrivate", now + 60)?;

    // KV keys must never leak raw IP addresses or private server names.
    let ip_key = rate_limit_kv_key(RateLimitScope::PrivateJoinIp, "203.0.113.10");
    let srv_key = rate_limit_kv_key(RateLimitScope::PrivateJoinServer, "SecretCrewName");
    assert!(ip_key.starts_with("rl:pji:"));
    assert!(!ip_key.contains("203.0.113.10"));
    assert!(srv_key.starts_with("rl:pjs:"));
    assert!(!srv_key.contains("SecretCrewName"));

    // Verify policy lookup defaults and header IP precedence.
    assert_eq!(RateLimitPolicy::private_join_per_ip().max_requests, 5);
    assert_eq!(
        extract_client_ip(Some("203.0.113.7"), Some("10.0.0.1, 10.0.0.2")),
        "203.0.113.7"
    );
    assert_eq!(
        extract_client_ip(None, Some("192.0.2.5, 192.0.2.6")),
        "192.0.2.5"
    );
    assert_eq!(extract_client_ip(None, None), "unknown");
    Ok(())
}
