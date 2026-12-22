//! `HMAC-SHA256` host authentication tokens (MAC-then-parse, constant-time
//! verification) and official node bearer token validation.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

use crate::http::WorkerError;

type HmacSha256 = Hmac<Sha256>;

/// Version prefix prepended to every signed host token.
pub const TOKEN_VERSION_PREFIX: &str = "rrt1";
/// Minimum accepted byte length for `HOST_TOKEN_SECRET` and `OFFICIAL_HOST_TOKEN`.
pub const MIN_SECRET_LEN: usize = 32;
/// Default lifetime of issued host tokens (`24 hours`).
pub const DEFAULT_HOST_TOKEN_TTL_SECS: u64 = 86_400;
/// Maximum allowed forward clock skew on token `iat` claims.
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

const JTI_LEN_BYTES: usize = 16;
const HMAC_SHA256_LEN: usize = 32;
const INVALID_TOKEN_MSG: &str = "invalid or expired host token";

/// Signed claims carried by an authenticated host bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTokenClaims {
    /// Directory server identifier bound to this token.
    #[serde(rename = "sid")]
    pub server_id: String,
    /// Unix timestamp (seconds) when the token was issued.
    #[serde(rename = "iat")]
    pub issued_at_unix: u64,
    /// Unix timestamp (seconds) after which the token expires.
    #[serde(rename = "exp")]
    pub expires_at_unix: u64,
    /// Random hex identifier ensuring every issued token is unique.
    pub jti: String,
    /// Whether this token authorizes an official public server entry.
    #[serde(rename = "off", default)]
    pub official: bool,
}

/// Signs a new `HMAC-SHA256` host token (`rrt1.<payload_b64>.<sig_b64>`).
///
/// # Errors
///
/// Returns [`WorkerError::Internal`] if `secret` is shorter than [`MIN_SECRET_LEN`],
/// parameters are invalid, randomness generation fails, or serialization fails.
pub fn sign_host_token(
    secret: &str,
    server_id: &str,
    now_unix: u64,
    ttl_secs: u64,
    official: bool,
) -> Result<String, WorkerError> {
    validate_secret(secret)?;
    if server_id.is_empty() {
        return Err(WorkerError::Internal(
            "empty server_id for token".to_owned(),
        ));
    }
    if ttl_secs == 0 {
        return Err(WorkerError::Internal(
            "token ttl_secs must be positive".to_owned(),
        ));
    }

    let mut jti_bytes = [0u8; JTI_LEN_BYTES];
    getrandom::fill(&mut jti_bytes)
        .map_err(|_| WorkerError::Internal("CSPRNG jti generation failed".to_owned()))?;

    let claims = HostTokenClaims {
        server_id: server_id.to_owned(),
        issued_at_unix: now_unix,
        expires_at_unix: now_unix.saturating_add(ttl_secs),
        jti: encode_hex_lower(&jti_bytes),
        official,
    };

    let payload_json = serde_json::to_vec(&claims)
        .map_err(|_| WorkerError::Internal("token claims serialization failed".to_owned()))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{TOKEN_VERSION_PREFIX}.{payload_b64}");
    let mac = compute_hmac(secret.as_bytes(), signing_input.as_bytes())?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac);

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies a signed host token using MAC-then-parse and constant-time comparison,
/// then enforces server binding, expiration, and clock-skew bounds.
///
/// # Errors
///
/// Returns [`WorkerError::Internal`] if `secret` is weaker than [`MIN_SECRET_LEN`],
/// or [`WorkerError::Unauthorized`] if the token is malformed, forged, expired, or
/// bound to a different server identifier.
pub fn verify_host_token(
    secret: &str,
    token: &str,
    expected_server_id: &str,
    now_unix: u64,
) -> Result<HostTokenClaims, WorkerError> {
    validate_secret(secret)?;
    let unauthorized = || WorkerError::Unauthorized(INVALID_TOKEN_MSG.to_owned());

    let mut parts = token.split('.');
    let version = parts.next().ok_or_else(unauthorized)?;
    let payload_b64 = parts.next().ok_or_else(unauthorized)?;
    let sig_b64 = parts.next().ok_or_else(unauthorized)?;
    if version != TOKEN_VERSION_PREFIX || payload_b64.is_empty() || parts.next().is_some() {
        return Err(unauthorized());
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| unauthorized())?;
    if sig_bytes.len() != HMAC_SHA256_LEN {
        return Err(unauthorized());
    }

    let signing_input = format!("{version}.{payload_b64}");
    let expected_mac = compute_hmac(secret.as_bytes(), signing_input.as_bytes())?;
    if !bool::from(sig_bytes.as_slice().ct_eq(expected_mac.as_slice())) {
        return Err(unauthorized());
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| unauthorized())?;
    let claims: HostTokenClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| unauthorized())?;

    if !ct_eq_str(&claims.server_id, expected_server_id) {
        return Err(unauthorized());
    }
    if now_unix > claims.expires_at_unix {
        return Err(unauthorized());
    }
    if claims.issued_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(unauthorized());
    }

    Ok(claims)
}

/// Extracts the token value from an HTTP `Authorization: Bearer <token>` header.
///
/// # Errors
///
/// Returns [`WorkerError::Unauthorized`] if the header is missing, does not use the
/// `Bearer` scheme (case-insensitive), or contains an empty token.
pub fn extract_bearer_token(auth_header: Option<&str>) -> Result<&str, WorkerError> {
    let unauthorized = || WorkerError::Unauthorized("missing or invalid bearer token".to_owned());
    let raw = auth_header.ok_or_else(unauthorized)?.trim();
    let (scheme, value) = raw.split_once(' ').ok_or_else(unauthorized)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(unauthorized());
    }
    let token = value.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err(unauthorized());
    }
    Ok(token)
}

/// Verifies an official node bearer token without leaking secret length via timing.
///
/// Both `presented` and `expected_secret` are keyed-hashed with `HMAC-SHA256` under
/// `expected_secret` before constant-time comparison of the fixed 32-byte digests.
///
/// # Errors
///
/// Returns [`WorkerError::Internal`] if `expected_secret` is shorter than [`MIN_SECRET_LEN`],
/// or [`WorkerError::Unauthorized`] when verification fails.
pub fn verify_official_token(presented: &str, expected_secret: &str) -> Result<(), WorkerError> {
    validate_secret(expected_secret)?;
    let key = expected_secret.as_bytes();
    let presented_mac = compute_hmac(key, presented.as_bytes())?;
    let expected_mac = compute_hmac(key, key)?;
    if bool::from(presented_mac.as_slice().ct_eq(expected_mac.as_slice())) {
        Ok(())
    } else {
        Err(WorkerError::Unauthorized(INVALID_TOKEN_MSG.to_owned()))
    }
}

fn validate_secret(secret: &str) -> Result<(), WorkerError> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(WorkerError::Internal(format!(
            "signing secret must be at least {MIN_SECRET_LEN} bytes"
        )));
    }
    Ok(())
}

fn compute_hmac(key: &[u8], data: &[u8]) -> Result<[u8; HMAC_SHA256_LEN], WorkerError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| WorkerError::Internal("HMAC key initialization failed".to_owned()))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; HMAC_SHA256_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn ct_eq_str(left: &str, right: &str) -> bool {
    let lb = left.as_bytes();
    let rb = right.as_bytes();
    lb.len() == rb.len() && bool::from(lb.ct_eq(rb))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}
