//! Pure-Rust state machine for official permanent public servers tracked by
//! the `OfficialServerRegistry` Durable Object.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use rr_api_types::{
    DIRECTORY_TTL_SECS, IrohEndpointInfo, PROTOCOL_VERSION, ServerEntry, ServerStatus,
    ServerVisibility, ValidationError, exceeds_server_max, is_server_full, validate_max_players,
    validate_server_name,
};
use serde::{Deserialize, Serialize};

use crate::http::{MAX_SERVER_ID_LEN, WorkerError};

/// Singleton Durable Object instance name coordinating official public servers.
pub const OFFICIAL_REGISTRY_OBJECT_NAME: &str = "global";
/// Durable Object storage key persisting [`OfficialRegistryState`].
pub const OFFICIAL_STORAGE_KEY: &str = "official_servers_v1";
/// Required identifier prefix for official server entries.
pub const OFFICIAL_SERVER_ID_PREFIX: &str = "off_";
/// Default expiration TTL (seconds) for official heartbeats (`150s`).
pub const DEFAULT_OFFICIAL_TTL_SECS: u64 = DIRECTORY_TTL_SECS;
/// Safety upper bound on the number of concurrent official servers tracked.
pub const MAX_OFFICIAL_SERVERS: usize = 32;

/// Heartbeat payload sent by an official `--relay-only` public server node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialHeartbeatRequest {
    /// Stable official identifier starting with `off_` (e.g. `off_eu_main`).
    pub id: String,
    /// Public display name shown in the desktop Join tab.
    pub name: String,
    /// Currently connected players.
    pub current_players: u16,
    /// Maximum allowed player capacity (`0` = unlimited across sessions).
    pub max_players: u16,
    /// Number of active game sessions currently hosted on the node.
    pub active_sessions: u16,
    /// Current availability state.
    pub status: ServerStatus,
    /// `iroh` endpoint info (must enforce `relay_only == true`).
    pub endpoint: IrohEndpointInfo,
    /// Wire protocol version served by this node.
    pub protocol_version: u32,
}

impl OfficialHeartbeatRequest {
    /// Validates protocol version, identifier prefix, bounds, and strict `relay_only` mode.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::ProtocolMismatch`] (`426`) or [`WorkerError::BadRequest`] (`400`).
    pub fn validate(&self) -> Result<(), WorkerError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(WorkerError::ProtocolMismatch {
                expected: PROTOCOL_VERSION,
                got: self.protocol_version,
            });
        }
        if !is_valid_official_id(&self.id) {
            return Err(WorkerError::BadRequest(format!(
                "official server id must start with '{OFFICIAL_SERVER_ID_PREFIX}' and be 5..={MAX_SERVER_ID_LEN} ASCII alphanumeric/'-'/'_' chars"
            )));
        }
        validate_server_name(&self.name)?;
        validate_max_players(self.max_players)?;
        if exceeds_server_max(self.current_players, self.max_players) {
            return Err(WorkerError::from(
                ValidationError::CurrentPlayersExceedsMax {
                    current: self.current_players,
                    max: self.max_players,
                },
            ));
        }
        self.endpoint.validate()?;
        if !self.endpoint.relay_only {
            return Err(WorkerError::BadRequest(
                "official public servers must advertise relay_only = true".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Persisted Durable Object record for one official permanent public server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialServerRecord {
    /// Official server identifier (`off_<slug>`).
    pub id: String,
    /// Trimmed display name.
    pub name: String,
    /// Connected player count.
    pub current_players: u16,
    /// Maximum capacity (`0` = unlimited across sessions).
    pub max_players: u16,
    /// Active sessions hosted by this node.
    pub active_sessions: u16,
    /// Current availability state.
    pub status: ServerStatus,
    /// `iroh` relay-only endpoint info.
    pub endpoint: IrohEndpointInfo,
    /// Wire protocol version.
    pub protocol_version: u32,
    /// Unix timestamp (seconds) of the last heartbeat.
    pub updated_at_unix: u64,
    /// Unix timestamp (seconds) when this entry expires if silent.
    pub expires_at_unix: u64,
}

impl OfficialServerRecord {
    /// Projects this record into the unified public directory [`ServerEntry`] contract.
    #[must_use]
    pub fn to_server_entry(&self) -> ServerEntry {
        ServerEntry {
            id: self.id.clone(),
            name: self.name.clone(),
            visibility: ServerVisibility::Public,
            official: true,
            current_players: self.current_players,
            max_players: self.max_players,
            status: self.status,
            endpoint: self.endpoint.clone(),
            protocol_version: self.protocol_version,
            updated_at_unix: self.updated_at_unix,
        }
    }
}

/// Serializable state held by the `OfficialServerRegistry` Durable Object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialRegistryState {
    /// Active official records keyed by server ID.
    pub servers: BTreeMap<String, OfficialServerRecord>,
}

impl OfficialRegistryState {
    /// Validates and records an official node heartbeat, pruning expired entries first.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::BadRequest`] (`400`), [`WorkerError::ProtocolMismatch`] (`426`),
    /// or [`WorkerError::Conflict`] (`409`) if [`MAX_OFFICIAL_SERVERS`] would be exceeded.
    pub fn upsert_heartbeat(
        &mut self,
        req: OfficialHeartbeatRequest,
        now_unix: u64,
    ) -> Result<OfficialServerRecord, WorkerError> {
        self.prune_expired(now_unix);
        req.validate()?;

        if !self.servers.contains_key(&req.id) && self.servers.len() >= MAX_OFFICIAL_SERVERS {
            return Err(WorkerError::Conflict(
                "maximum official server count reached".to_owned(),
            ));
        }

        let status = if req.status == ServerStatus::Online
            && is_server_full(req.current_players, req.max_players)
        {
            ServerStatus::Full
        } else {
            req.status
        };

        let record = OfficialServerRecord {
            id: req.id.clone(),
            name: req.name.trim().to_owned(),
            current_players: req.current_players,
            max_players: req.max_players,
            active_sessions: req.active_sessions,
            status,
            endpoint: req.endpoint,
            protocol_version: req.protocol_version,
            updated_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(DEFAULT_OFFICIAL_TTL_SECS),
        };
        self.servers.insert(req.id, record.clone());
        Ok(record)
    }

    /// Transitions an existing official server to [`ServerStatus::Offline`].
    pub fn mark_offline(&mut self, server_id: &str, now_unix: u64) -> bool {
        let Some(record) = self.servers.get_mut(server_id) else {
            return false;
        };
        record.status = ServerStatus::Offline;
        record.current_players = 0;
        record.active_sessions = 0;
        record.updated_at_unix = now_unix;
        true
    }

    /// Removes an official server entry immediately.
    pub fn remove(&mut self, server_id: &str) -> bool {
        self.servers.remove(server_id).is_some()
    }

    /// Removes all entries whose expiration timestamp has elapsed and returns how many were dropped.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.servers.len();
        self.servers
            .retain(|_, record| record.expires_at_unix > now_unix);
        before.saturating_sub(self.servers.len())
    }

    /// Returns the earliest expiration timestamp across tracked servers, if any.
    #[must_use]
    pub fn next_expiration_unix(&self) -> Option<u64> {
        self.servers.values().map(|r| r.expires_at_unix).min()
    }

    /// Returns all active (non-expired, non-offline) official entries sorted by display name.
    #[must_use]
    pub fn list_active_entries(&self, now_unix: u64) -> Vec<ServerEntry> {
        let mut entries: Vec<ServerEntry> = self
            .servers
            .values()
            .filter(|r| r.expires_at_unix > now_unix && r.status != ServerStatus::Offline)
            .map(OfficialServerRecord::to_server_entry)
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries
    }

    /// Returns the number of tracked official server records (including offline until pruned).
    #[must_use]
    pub fn len(&self) -> usize {
        self.servers.len()
    }

    /// Returns `true` when no official server records are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    /// Fetches a specific official server record by identifier.
    #[must_use]
    pub fn get(&self, server_id: &str) -> Option<&OfficialServerRecord> {
        self.servers.get(server_id)
    }
}

/// Merges official Durable Object servers and community KV servers into one sorted
/// public list, deduplicating by ID (official entries take precedence).
#[must_use]
pub fn merge_with_community_servers(
    official: Vec<ServerEntry>,
    community: Vec<ServerEntry>,
) -> Vec<ServerEntry> {
    let mut by_id: BTreeMap<String, ServerEntry> = BTreeMap::new();
    for entry in community {
        if entry.visibility == ServerVisibility::Public {
            by_id.insert(entry.id.clone(), entry);
        }
    }
    for entry in official {
        if entry.visibility == ServerVisibility::Public {
            by_id.insert(entry.id.clone(), entry);
        }
    }

    let mut merged: Vec<ServerEntry> = by_id.into_values().collect();
    merged.sort_by(|a, b| {
        Reverse(a.official)
            .cmp(&Reverse(b.official))
            .then_with(|| Reverse(a.updated_at_unix).cmp(&Reverse(b.updated_at_unix)))
            .then_with(|| a.name.cmp(&b.name))
    });
    merged
}

fn is_valid_official_id(raw: &str) -> bool {
    raw.starts_with(OFFICIAL_SERVER_ID_PREFIX)
        && raw.len() > OFFICIAL_SERVER_ID_PREFIX.len()
        && raw.len() <= MAX_SERVER_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
