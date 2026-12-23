//! KV storage schema, key helpers, and test-friendly storage abstraction for
//! the online server directory.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;

use rr_api_types::{IrohEndpointInfo, ServerEntry, ServerStatus, ServerVisibility};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::KvStore;

use crate::auth::MIN_KV_TTL_SECS;
use crate::http::WorkerError;

/// KV key prefix isolating public server records (safe to list).
pub const PUBLIC_PREFIX: &str = "pub:";
/// KV key prefix isolating private server records (never listed publicly).
pub const PRIVATE_PREFIX: &str = "prv:";
/// KV key prefix storing hashed server-name uniqueness and lookup indices.
pub const NAME_INDEX_PREFIX: &str = "name:";

const SERVER_ID_RANDOM_BYTES: usize = 12;
const NAME_HASH_PREFIX_BYTES: usize = 16;
const MAX_LIST_PAGES: usize = 10;

/// Stored KV record representing one active public or private server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredServerRecord {
    /// Assigned directory server identifier (`pub_<hex>` or `prv_<hex>`).
    pub id: String,
    /// Trimmed display name chosen by the host.
    pub name: String,
    /// Visibility mode (`public` or `private`).
    pub visibility: ServerVisibility,
    /// `true` for official servers operated by Rivals Revive.
    pub official: bool,
    /// Current connected player count.
    pub current_players: u16,
    /// Maximum allowed player capacity (`0` = unlimited across sessions).
    pub max_players: u16,
    /// Current availability status.
    pub status: ServerStatus,
    /// `iroh` addressing metadata.
    pub endpoint: IrohEndpointInfo,
    /// Wire protocol version served by this host.
    pub protocol_version: u32,
    /// Unix timestamp (seconds) of the last registration or heartbeat.
    pub updated_at_unix: u64,
    /// Unix timestamp (seconds) when this record expires if no heartbeat arrives.
    pub expires_at_unix: u64,
    /// WASM-calibrated `Argon2id` PHC hash for private servers (`None` for public).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
}

impl fmt::Debug for StoredServerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredServerRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("visibility", &self.visibility)
            .field("official", &self.official)
            .field("current_players", &self.current_players)
            .field("max_players", &self.max_players)
            .field("status", &self.status)
            .field("endpoint", &self.endpoint)
            .field("protocol_version", &self.protocol_version)
            .field("updated_at_unix", &self.updated_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl StoredServerRecord {
    /// Projects this record into the public API [`ServerEntry`] without secrets or TTL internals.
    #[must_use]
    pub fn to_server_entry(&self) -> ServerEntry {
        ServerEntry {
            id: self.id.clone(),
            name: self.name.clone(),
            visibility: self.visibility,
            official: self.official,
            current_players: self.current_players,
            max_players: self.max_players,
            status: self.status,
            endpoint: self.endpoint.clone(),
            protocol_version: self.protocol_version,
            updated_at_unix: self.updated_at_unix,
        }
    }
}

/// Secondary KV index mapping a hashed lowercase server name to its active record ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameIndexRecord {
    /// Referenced server identifier.
    pub server_id: String,
    /// Visibility of the referenced server.
    pub visibility: ServerVisibility,
    /// Unix timestamp (seconds) matching the referenced server's expiration.
    pub expires_at_unix: u64,
}

/// Generates a random, prefix-tagged directory server identifier.
///
/// # Errors
///
/// Returns [`WorkerError::Internal`] if CSPRNG generation fails.
pub fn generate_server_id(visibility: ServerVisibility) -> Result<String, WorkerError> {
    let mut raw = [0u8; SERVER_ID_RANDOM_BYTES];
    getrandom::fill(&mut raw)
        .map_err(|_| WorkerError::Internal("CSPRNG server id generation failed".to_owned()))?;
    let prefix = match visibility {
        ServerVisibility::Public => "pub_",
        ServerVisibility::Private => "prv_",
    };
    Ok(format!("{prefix}{}", encode_hex_lower(&raw)))
}

/// Maps a server identifier (`pub_<hex>` or `prv_<hex>`) to its isolated KV key.
///
/// # Errors
///
/// Returns [`WorkerError::NotFound`] if the identifier does not carry a valid prefix.
pub fn server_kv_key(server_id: &str) -> Result<String, WorkerError> {
    if server_id.starts_with("pub_") {
        Ok(format!("{PUBLIC_PREFIX}{server_id}"))
    } else if server_id.starts_with("prv_") {
        Ok(format!("{PRIVATE_PREFIX}{server_id}"))
    } else {
        Err(WorkerError::NotFound("server not found".to_owned()))
    }
}

/// Builds a privacy-preserving KV key for case-insensitive server-name indexing.
///
/// Private server names are never stored verbatim in KV key listings.
#[must_use]
pub fn normalize_server_name_key(name: &str) -> String {
    let normalized = name.trim().to_ascii_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(NAME_INDEX_PREFIX.as_bytes());
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{NAME_INDEX_PREFIX}{}",
        encode_hex_lower(&digest[..NAME_HASH_PREFIX_BYTES])
    )
}

/// Storage abstraction decoupling directory logic from Cloudflare's WASM KV runtime.
pub trait DirectoryKv {
    /// Fetches the raw string stored at `key`, or `None` if absent/expired.
    fn get_str(&self, key: &str) -> impl Future<Output = Result<Option<String>, WorkerError>>;
    /// Writes `value` at `key` with a TTL in seconds.
    fn put_str_ttl(
        &self,
        key: &str,
        value: String,
        ttl_secs: u64,
    ) -> impl Future<Output = Result<(), WorkerError>>;
    /// Removes `key` if present.
    fn delete(&self, key: &str) -> impl Future<Output = Result<(), WorkerError>>;
    /// Lists all active keys starting with `prefix`.
    fn list_prefix(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>, WorkerError>>;
}

/// Cloudflare KV adapter backed by a bound `worker::KvStore`.
pub struct CloudflareKvStore<'a> {
    kv: &'a KvStore,
}

impl fmt::Debug for CloudflareKvStore<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareKvStore").finish_non_exhaustive()
    }
}

impl<'a> CloudflareKvStore<'a> {
    /// Wraps a borrowed `SERVERS_KV` binding.
    #[must_use]
    pub const fn new(kv: &'a KvStore) -> Self {
        Self { kv }
    }
}

impl DirectoryKv for CloudflareKvStore<'_> {
    async fn get_str(&self, key: &str) -> Result<Option<String>, WorkerError> {
        self.kv
            .get(key)
            .text()
            .await
            .map_err(|err| WorkerError::Internal(format!("KV get failed: {err}")))
    }

    async fn put_str_ttl(
        &self,
        key: &str,
        value: String,
        ttl_secs: u64,
    ) -> Result<(), WorkerError> {
        self.kv
            .put(key, value)
            .map_err(|err| WorkerError::Internal(format!("KV put init failed: {err}")))?
            .expiration_ttl(ttl_secs.max(MIN_KV_TTL_SECS))
            .execute()
            .await
            .map_err(|err| WorkerError::Internal(format!("KV put failed: {err}")))
    }

    async fn delete(&self, key: &str) -> Result<(), WorkerError> {
        self.kv
            .delete(key)
            .await
            .map_err(|err| WorkerError::Internal(format!("KV delete failed: {err}")))
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, WorkerError> {
        let mut keys = Vec::new();
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_LIST_PAGES {
            let mut builder = self.kv.list().prefix(prefix.to_owned());
            if let Some(cur) = cursor.take() {
                builder = builder.cursor(cur);
            }
            let page = builder
                .execute()
                .await
                .map_err(|err| WorkerError::Internal(format!("KV list failed: {err}")))?;
            for entry in page.keys {
                keys.push(entry.name);
            }
            if page.list_complete {
                break;
            }
            cursor = page.cursor;
            if cursor.is_none() {
                break;
            }
        }

        Ok(keys)
    }
}

/// Deterministic in-memory KV store simulating TTL expiration for native tests.
#[derive(Debug)]
pub struct MemoryDirectoryKv {
    entries: RefCell<BTreeMap<String, (String, u64)>>,
    now_unix: Cell<u64>,
}

impl MemoryDirectoryKv {
    /// Creates an empty in-memory KV initialized at `initial_now_unix`.
    #[must_use]
    pub fn new(initial_now_unix: u64) -> Self {
        Self {
            entries: RefCell::new(BTreeMap::new()),
            now_unix: Cell::new(initial_now_unix),
        }
    }

    /// Sets the simulated clock timestamp in Unix seconds.
    pub fn set_now(&self, now_unix: u64) {
        self.now_unix.set(now_unix);
    }

    /// Advances the simulated clock by `delta_secs` seconds.
    pub fn advance(&self, delta_secs: u64) {
        self.now_unix
            .set(self.now_unix.get().saturating_add(delta_secs));
    }

    /// Returns the current simulated Unix timestamp.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.now_unix.get()
    }

    /// Returns all currently unexpired keys (for test assertions).
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        let now = self.now_unix.get();
        self.entries
            .borrow()
            .iter()
            .filter(|(_, (_, exp))| *exp > now)
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Returns all currently unexpired stored values (for privacy assertions in tests).
    #[must_use]
    pub fn values(&self) -> Vec<String> {
        let now = self.now_unix.get();
        self.entries
            .borrow()
            .values()
            .filter(|(_, exp)| *exp > now)
            .map(|(v, _)| v.clone())
            .collect()
    }
}

impl DirectoryKv for MemoryDirectoryKv {
    fn get_str(&self, key: &str) -> impl Future<Output = Result<Option<String>, WorkerError>> {
        let now = self.now_unix.get();
        let mut map = self.entries.borrow_mut();
        std::future::ready(match map.get(key) {
            Some((value, exp)) if *exp > now => Ok(Some(value.clone())),
            Some(_) => {
                map.remove(key);
                Ok(None)
            }
            None => Ok(None),
        })
    }

    fn put_str_ttl(
        &self,
        key: &str,
        value: String,
        ttl_secs: u64,
    ) -> impl Future<Output = Result<(), WorkerError>> {
        let expires_at = self
            .now_unix
            .get()
            .saturating_add(ttl_secs.max(MIN_KV_TTL_SECS));
        self.entries
            .borrow_mut()
            .insert(key.to_owned(), (value, expires_at));
        std::future::ready(Ok(()))
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), WorkerError>> {
        self.entries.borrow_mut().remove(key);
        std::future::ready(Ok(()))
    }

    fn list_prefix(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>, WorkerError>> {
        let now = self.now_unix.get();
        let mut map = self.entries.borrow_mut();
        map.retain(|_, (_, exp)| *exp > now);
        std::future::ready(Ok(map
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()))
    }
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
