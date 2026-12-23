//! Server moderation primitives: player kick/ban events and encrypted persistent
//! banlist keyed by EA Account ID (with associated `PersonaId` alias indexing).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rr_core::{AppPaths, CoreError, LocalSecretStore};
use rr_protocol::gamemanager::TargetedNotification;
use serde::{Deserialize, Serialize};

use crate::error::ServerError;

/// `iroh` QUIC application close code sent when kicking a player.
pub const IROH_CLOSE_CODE_KICKED: u32 = 4001;
/// `iroh` QUIC application close code sent when banning a player (or rejecting a banned peer).
pub const IROH_CLOSE_CODE_BANNED: u32 = 4003;
/// AEAD associated-data context binding `banlist.enc` to this schema and purpose.
pub const BANLIST_AEAD_CONTEXT: &str = "rivals-revive.moderation.banlist.v1";
/// Maximum number of moderation events retained in memory.
pub const MAX_MODERATION_HISTORY: usize = 1024;
/// Maximum allowed EA Account ID length in characters.
const MAX_EA_ACCOUNT_ID_LEN: usize = 128;

/// Persistent ban entry anchored on a player's EA Account ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanRecord {
    /// Canonical trimmed EA Account identifier.
    pub ea_account_id: String,
    /// Associated `PersonaId` / career save identifiers (sorted, deduplicated, non-zero).
    pub persona_ids: Vec<i64>,
    /// Last known display persona when the ban was issued.
    pub last_display_name: String,
    /// Optional human-readable moderation reason.
    pub reason: Option<String>,
    /// Unix timestamp (seconds) when the ban was recorded.
    pub banned_at_unix: i64,
}

/// Admission check result returned when inspecting a connecting/authenticating player.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Player is permitted to join the server.
    Allowed,
    /// Player matches a persistent ban record and must be rejected immediately.
    Banned {
        /// Matched banned EA Account ID.
        ea_account_id: String,
        /// Optional moderation reason stored with the ban record.
        reason: Option<String>,
    },
}

/// Structured moderation event emitted for live activity feeds and audit history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModerationEvent {
    /// An online player was kicked from the server.
    PlayerKicked {
        /// Kicked player `Blaze` UID.
        uid: i64,
        /// EA Account ID if known.
        ea_account_id: Option<String>,
        /// Last display name.
        display_name: String,
        /// Session `GID` the player was seated in, if any.
        session_gid: Option<i64>,
        /// Optional kick reason.
        reason: Option<String>,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// An EA Account (and optional active session) was banned permanently.
    PlayerBanned {
        /// Online `Blaze` UID expelled, if the player was connected.
        uid: Option<i64>,
        /// Canonical banned EA Account ID.
        ea_account_id: String,
        /// Associated `PersonaId` aliases stored with the ban.
        persona_ids: Vec<i64>,
        /// Display name recorded with the ban.
        display_name: String,
        /// Session `GID` expelled from, if any.
        session_gid: Option<i64>,
        /// Optional ban reason.
        reason: Option<String>,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A previously banned EA Account was unbanned.
    PlayerUnbanned {
        /// Canonical unbanned EA Account ID.
        ea_account_id: String,
        /// Last display name from the removed record.
        display_name: String,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
    /// A banned client attempted to connect or authenticate and was refused.
    BannedConnectionRejected {
        /// Presented EA Account ID, if any.
        ea_account_id: Option<String>,
        /// Presented `PersonaId`, if any.
        persona_id: Option<i64>,
        /// Canonical EA Account ID from the matching ban entry.
        matched_ea_id: String,
        /// Unix timestamp (seconds).
        at_unix: i64,
    },
}

/// Result returned after executing a kick or ban action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModerationActionResult {
    /// Expelled `Blaze` UID, if the target was online.
    pub kicked_uid: Option<i64>,
    /// `iroh` peer slot to disconnect from `PeerMeshRouter`, if known.
    pub peer_slot: Option<u16>,
    /// Session notifications already delivered to remaining peers.
    pub notifications: Vec<TargetedNotification>,
    /// Game IDs whose host migration began due to expelling the session host.
    pub migrations_started: Vec<i64>,
    /// Structured event describing the completed moderation action.
    pub event: ModerationEvent,
}

#[derive(Debug)]
struct EncryptedBanStore {
    secret_store: LocalSecretStore,
    file_path: PathBuf,
}

/// Encrypted persistent banlist indexed by normalized EA Account ID and `PersonaId`.
#[derive(Debug)]
pub struct BanList {
    records: BTreeMap<String, BanRecord>,
    persona_index: BTreeMap<i64, String>,
    store: Option<EncryptedBanStore>,
}

impl Default for BanList {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl BanList {
    /// Creates an empty in-memory banlist with no disk persistence.
    #[must_use]
    pub const fn in_memory() -> Self {
        Self {
            records: BTreeMap::new(),
            persona_index: BTreeMap::new(),
            store: None,
        }
    }

    /// Opens or initializes an encrypted `banlist.enc` under `paths.data_dir()/moderation/`.
    ///
    /// On Windows, the AEAD master key is protected by DPAPI; on Unix, restricted to `0600`.
    /// Existing tampered or undecryptable banlists return an error rather than silently
    /// wiping active bans.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if key initialization, authenticated decryption,
    /// or JSON decoding fails.
    pub fn open(paths: &AppPaths) -> Result<Self, ServerError> {
        let secret_store = LocalSecretStore::open(paths)
            .map_err(|err| ServerError::Internal(format!("banlist secret store init: {err}")))?;
        let file_path = paths.data_dir().join("moderation").join("banlist.enc");

        let mut list = Self {
            records: BTreeMap::new(),
            persona_index: BTreeMap::new(),
            store: Some(EncryptedBanStore {
                secret_store,
                file_path: file_path.clone(),
            }),
        };

        if !file_path.exists() {
            return Ok(list);
        }

        let Some(store) = &list.store else {
            return Ok(list);
        };
        let plain = store
            .secret_store
            .read_secret_file(&file_path, BANLIST_AEAD_CONTEXT)
            .map_err(|err| match err {
                CoreError::DecryptionFailed => ServerError::Internal(
                    "banlist integrity check failed (tampered or wrong key); refusing to clear bans"
                        .to_owned(),
                ),
                other => ServerError::Internal(format!("failed to read encrypted banlist: {other}")),
            })?;

        let entries: Vec<BanRecord> = serde_json::from_slice(&plain).map_err(|err| {
            ServerError::Internal(format!(
                "corrupted banlist payload; refusing to clear bans: {err}"
            ))
        })?;

        for entry in entries {
            let key = normalize_ea_key(&entry.ea_account_id)?;
            for &pid in &entry.persona_ids {
                if pid != 0 {
                    list.persona_index.insert(pid, key.clone());
                }
            }
            list.records.insert(key, entry);
        }
        Ok(list)
    }

    /// Returns the encrypted banlist file path when disk-backed.
    #[must_use]
    pub fn file_path(&self) -> Option<&Path> {
        self.store.as_ref().map(|s| s.file_path.as_path())
    }

    /// Returns the number of banned EA accounts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` when no EA accounts are banned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Adds or merges a ban entry keyed by normalized EA Account ID and persists it atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] if `ea_account_id` is empty/invalid or
    /// [`ServerError::Internal`] if encrypted persistence fails.
    pub fn ban(&mut self, mut record: BanRecord) -> Result<BanRecord, ServerError> {
        let canonical = normalize_ea_id(&record.ea_account_id)?;
        let key = canonical.to_ascii_lowercase();
        record.ea_account_id = canonical;

        if let Some(existing) = self.records.get(&key) {
            record.persona_ids.extend_from_slice(&existing.persona_ids);
            if record.last_display_name.trim().is_empty() {
                record
                    .last_display_name
                    .clone_from(&existing.last_display_name);
            }
            if record.reason.is_none() {
                record.reason.clone_from(&existing.reason);
            }
        }
        record.persona_ids.retain(|&pid| pid != 0);
        record.persona_ids.sort_unstable();
        record.persona_ids.dedup();

        // Purge stale persona index entries pointing at this key before inserting updated aliases.
        self.persona_index.retain(|_, v| v != &key);
        for &pid in &record.persona_ids {
            self.persona_index.insert(pid, key.clone());
        }

        let prev = self.records.insert(key.clone(), record.clone());
        if let Err(err) = self.persist() {
            // Roll back in-memory state if encrypted disk persistence fails.
            self.persona_index.retain(|_, v| v != &key);
            if let Some(old) = prev {
                for &pid in &old.persona_ids {
                    self.persona_index.insert(pid, key.clone());
                }
                self.records.insert(key, old);
            } else {
                self.records.remove(&key);
            }
            return Err(err);
        }
        Ok(record)
    }

    /// Removes the ban for `ea_account_id` (case-insensitive) and persists atomically.
    /// Returns the removed record if present.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] if `ea_account_id` is empty/invalid or
    /// [`ServerError::Internal`] if encrypted persistence fails.
    pub fn unban(&mut self, ea_account_id: &str) -> Result<Option<BanRecord>, ServerError> {
        let key = normalize_ea_key(ea_account_id)?;
        let Some(removed) = self.records.remove(&key) else {
            return Ok(None);
        };
        let prev_personas: Vec<i64> = self
            .persona_index
            .iter()
            .filter(|(_, v)| v.as_str() == key)
            .map(|(&pid, _)| pid)
            .collect();
        for pid in &prev_personas {
            self.persona_index.remove(pid);
        }

        if let Err(err) = self.persist() {
            for pid in prev_personas {
                self.persona_index.insert(pid, key.clone());
            }
            self.records.insert(key, removed);
            return Err(err);
        }
        Ok(Some(removed))
    }

    /// Checks whether the presented `ea_account_id` or `persona_id` matches an active ban.
    #[must_use]
    pub fn check(
        &self,
        ea_account_id: Option<&str>,
        persona_id: Option<i64>,
    ) -> Option<&BanRecord> {
        if let Some(raw) = ea_account_id {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && let Some(rec) = self.records.get(&trimmed.to_ascii_lowercase())
            {
                return Some(rec);
            }
        }
        if let Some(pid) = persona_id
            && pid != 0
            && let Some(key) = self.persona_index.get(&pid)
        {
            return self.records.get(key);
        }
        None
    }

    /// Returns all active ban entries sorted by `banned_at_unix` descending, then EA ID ascending.
    #[must_use]
    pub fn list(&self) -> Vec<BanRecord> {
        let mut items: Vec<BanRecord> = self.records.values().cloned().collect();
        items.sort_by(|a, b| {
            b.banned_at_unix
                .cmp(&a.banned_at_unix)
                .then_with(|| a.ea_account_id.cmp(&b.ea_account_id))
        });
        items
    }

    fn persist(&self) -> Result<(), ServerError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let records: Vec<&BanRecord> = self.records.values().collect();
        let json = serde_json::to_vec(&records)
            .map_err(|err| ServerError::Internal(format!("banlist JSON encode: {err}")))?;
        store
            .secret_store
            .write_secret_file(&store.file_path, BANLIST_AEAD_CONTEXT, &json)
            .map_err(|err| ServerError::Internal(format!("banlist encrypted write: {err}")))
    }
}

/// Validates and trims an EA Account identifier.
///
/// # Errors
///
/// Returns [`ServerError::InvalidConfig`] if empty, oversized, or containing control chars.
pub fn normalize_ea_id(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_EA_ACCOUNT_ID_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(ServerError::InvalidConfig(
            "EA Account ID must be 1..=128 non-control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn normalize_ea_key(raw: &str) -> Result<String, ServerError> {
    Ok(normalize_ea_id(raw)?.to_ascii_lowercase())
}
