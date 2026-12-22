//! Fixed-window anti-brute-force rate limiting for Worker endpoints.
//!
//! Raw client IPs and private server names are always `SHA-256` hashed before
//! forming KV keys so no sensitive caller metadata is stored in plaintext.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::KvStore;

use crate::http::WorkerError;

/// Minimum TTL accepted by Cloudflare KV (`60` seconds).
pub const MIN_KV_TTL_SECS: u64 = 60;
const KEY_HASH_PREFIX_BYTES: usize = 16;

/// Logical scope isolating rate-limit counters across endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitScope {
    /// Private server join attempts keyed by client IP.
    PrivateJoinIp,
    /// Private server join attempts keyed by target server name.
    PrivateJoinServer,
    /// Server registrations keyed by client IP.
    RegisterIp,
    /// Host heartbeats keyed by server ID.
    HeartbeatServer,
    /// Public directory listings keyed by client IP.
    PublicListIp,
}

impl RateLimitScope {
    /// Returns the compact KV namespace prefix for this scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateJoinIp => "pji",
            Self::PrivateJoinServer => "pjs",
            Self::RegisterIp => "reg",
            Self::HeartbeatServer => "hb",
            Self::PublicListIp => "pub",
        }
    }
}

/// Request quota and fixed window length for a [`RateLimitScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    /// Maximum number of requests allowed per window.
    pub max_requests: u32,
    /// Window duration in seconds.
    pub window_secs: u64,
}

impl RateLimitPolicy {
    /// Private join limit per client IP (`5` attempts / `60s`).
    #[must_use]
    pub const fn private_join_per_ip() -> Self {
        Self {
            max_requests: 5,
            window_secs: 60,
        }
    }

    /// Private join limit per target server name (`10` attempts / `60s`).
    #[must_use]
    pub const fn private_join_per_server() -> Self {
        Self {
            max_requests: 10,
            window_secs: 60,
        }
    }

    /// Server registration limit per client IP (`5` / `60s`).
    #[must_use]
    pub const fn register_per_ip() -> Self {
        Self {
            max_requests: 5,
            window_secs: 60,
        }
    }

    /// Heartbeat limit per registered server ID (`4` / `60s`).
    #[must_use]
    pub const fn heartbeat_per_server() -> Self {
        Self {
            max_requests: 4,
            window_secs: 60,
        }
    }

    /// Public directory listing limit per client IP (`30` / `60s`).
    #[must_use]
    pub const fn public_list_per_ip() -> Self {
        Self {
            max_requests: 30,
            window_secs: 60,
        }
    }
}

/// Persisted counter for one fixed rate-limit window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitBucket {
    /// Number of accepted requests in the current window.
    pub count: u32,
    /// Unix timestamp (seconds) when the window resets.
    pub reset_at_unix: u64,
}

/// Builds a privacy-preserving KV key by hashing `scope:key_material` with `SHA-256`.
#[must_use]
pub fn rate_limit_kv_key(scope: RateLimitScope, key_material: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scope.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(key_material.as_bytes());
    let digest = hasher.finalize();

    let mut hex = String::with_capacity(KEY_HASH_PREFIX_BYTES * 2);
    for &byte in &digest[..KEY_HASH_PREFIX_BYTES] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    format!("rl:{}:{hex}", scope.as_str())
}

/// Evaluates and advances a fixed-window [`RateLimitBucket`].
///
/// # Errors
///
/// Returns [`WorkerError::RateLimited`] (`429`) when the active window is exhausted.
pub fn evaluate_rate_limit(
    existing: Option<RateLimitBucket>,
    policy: RateLimitPolicy,
    now_unix: u64,
) -> Result<RateLimitBucket, WorkerError> {
    if let Some(bucket) = existing
        && now_unix < bucket.reset_at_unix
    {
        if bucket.count >= policy.max_requests {
            let retry_after_secs = bucket.reset_at_unix.saturating_sub(now_unix).max(1);
            return Err(WorkerError::RateLimited {
                message: "too many requests; please retry later".to_owned(),
                retry_after_secs,
            });
        }
        return Ok(RateLimitBucket {
            count: bucket.count.saturating_add(1),
            reset_at_unix: bucket.reset_at_unix,
        });
    }

    Ok(RateLimitBucket {
        count: 1,
        reset_at_unix: now_unix.saturating_add(policy.window_secs.max(1)),
    })
}

/// In-memory rate-limit store for deterministic native unit/integration tests.
#[derive(Debug, Default)]
pub struct MemoryRateLimitStore {
    buckets: BTreeMap<String, RateLimitBucket>,
}

impl MemoryRateLimitStore {
    /// Creates an empty in-memory rate-limit store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks and records one request against `(scope, key_material)`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::RateLimited`] (`429`) when the quota is exceeded.
    pub fn check(
        &mut self,
        scope: RateLimitScope,
        key_material: &str,
        policy: RateLimitPolicy,
        now_unix: u64,
    ) -> Result<RateLimitBucket, WorkerError> {
        let key = rate_limit_kv_key(scope, key_material);
        let existing = self.buckets.get(&key).copied();
        let updated = evaluate_rate_limit(existing, policy, now_unix)?;
        self.buckets.insert(key, updated);
        Ok(updated)
    }

    /// Enforces both per-IP and per-server-name limits for a private server join attempt.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::RateLimited`] (`429`) if either quota is exceeded.
    pub fn check_private_join(
        &mut self,
        client_ip: &str,
        server_name: &str,
        now_unix: u64,
    ) -> Result<(), WorkerError> {
        self.check(
            RateLimitScope::PrivateJoinIp,
            client_ip,
            RateLimitPolicy::private_join_per_ip(),
            now_unix,
        )?;
        self.check(
            RateLimitScope::PrivateJoinServer,
            server_name,
            RateLimitPolicy::private_join_per_server(),
            now_unix,
        )?;
        Ok(())
    }
}

/// Checks and persists a rate-limit counter in Cloudflare KV (`SERVERS_KV`).
///
/// # Errors
///
/// Returns [`WorkerError::RateLimited`] (`429`) if the quota is exceeded, or
/// [`WorkerError::Internal`] if KV read/write fails.
pub async fn check_kv_rate_limit(
    kv: &KvStore,
    scope: RateLimitScope,
    key_material: &str,
    policy: RateLimitPolicy,
    now_unix: u64,
) -> Result<(), WorkerError> {
    let key = rate_limit_kv_key(scope, key_material);
    let existing = kv
        .get(&key)
        .json::<RateLimitBucket>()
        .await
        .map_err(|err| WorkerError::Internal(format!("rate-limit KV read failed: {err}")))?;

    let updated = evaluate_rate_limit(existing, policy, now_unix)?;
    let encoded = serde_json::to_string(&updated)
        .map_err(|err| WorkerError::Internal(format!("rate-limit encode failed: {err}")))?;
    let ttl = updated
        .reset_at_unix
        .saturating_sub(now_unix)
        .max(MIN_KV_TTL_SECS);

    kv.put(&key, encoded)
        .map_err(|err| WorkerError::Internal(format!("rate-limit KV put failed: {err}")))?
        .expiration_ttl(ttl)
        .execute()
        .await
        .map_err(|err| WorkerError::Internal(format!("rate-limit KV write failed: {err}")))?;

    Ok(())
}

/// Extracts the caller IP preferring Cloudflare's `CF-Connecting-IP` header, then the
/// first entry of `X-Forwarded-For`, falling back to `"unknown"`.
#[must_use]
pub fn extract_client_ip(cf_connecting_ip: Option<&str>, x_forwarded_for: Option<&str>) -> String {
    if let Some(ip) = cf_connecting_ip.map(str::trim).filter(|s| !s.is_empty()) {
        return ip.to_owned();
    }
    if let Some(first) = x_forwarded_for
        .and_then(|val| val.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return first.to_owned();
    }
    "unknown".to_owned()
}
