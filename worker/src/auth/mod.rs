//! Authentication, WASM-calibrated private-server password hashing,
//! `HMAC-SHA256` host tokens, and anti-brute-force rate limiting.

pub mod password;
pub mod rate_limit;
pub mod token;

pub use password::{WasmArgon2Params, hash_password, hash_password_with_params, verify_password};
pub use rate_limit::{
    MIN_KV_TTL_SECS, MemoryRateLimitStore, RateLimitBucket, RateLimitPolicy, RateLimitScope,
    check_kv_rate_limit, evaluate_rate_limit, extract_client_ip, rate_limit_kv_key,
};
pub use token::{
    DEFAULT_HOST_TOKEN_TTL_SECS, HostTokenClaims, MAX_CLOCK_SKEW_SECS, MIN_SECRET_LEN,
    TOKEN_VERSION_PREFIX, extract_bearer_token, sign_host_token, verify_host_token,
    verify_official_token,
};
