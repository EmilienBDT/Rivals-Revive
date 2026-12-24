//! Atomic local persistence for known lobby player profiles and validated JPEG avatars.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rr_core::restrict_path_to_current_user;
use rr_protocol::bytevault::{ByteVaultServerState, JPEG_MAGIC};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::ServerError;

/// Maximum accepted avatar image size stored by the server (`2 MiB`).
pub const MAX_AVATAR_BYTES: usize = 2 * 1024 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persisted metadata for a player known to this hosted server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownPlayerProfile {
    /// Primary `Blaze` user identifier.
    pub uid: i64,
    /// Optional EA Account identifier used for moderation/bans.
    pub ea_account_id: Option<String>,
    /// Optional `PersonaId` / career save identifier alias.
    pub persona_id: Option<i64>,
    /// Last known display persona.
    pub display_name: String,
    /// Lowercase hex `SHA-256` digest of the stored JPEG avatar, if any.
    pub avatar_sha256: Option<String>,
    /// Count of owned official DLC entitlements reported on last connect.
    pub dlc_count: usize,
    /// Unix timestamp (seconds) of the last observed activity.
    pub last_seen_unix: i64,
}

/// Disk-backed atomic store under `<data_root>/lobby/`.
#[derive(Debug, Clone)]
pub struct LobbyProfileStore {
    root: PathBuf,
}

impl LobbyProfileStore {
    /// Creates a store rooted at `<data_root>/lobby`.
    #[must_use]
    pub fn from_data_root(data_root: &Path) -> Self {
        Self {
            root: data_root.join("lobby"),
        }
    }

    /// Returns the `lobby/` root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the path to `known_players.json`.
    #[must_use]
    pub fn profiles_file(&self) -> PathBuf {
        self.root.join("known_players.json")
    }

    /// Returns the directory holding `<uid>.jpg` avatars.
    #[must_use]
    pub fn avatars_dir(&self) -> PathBuf {
        self.root.join("avatars")
    }

    /// Returns the path to a player's stored JPEG avatar file.
    #[must_use]
    pub fn avatar_path(&self, uid: i64) -> PathBuf {
        self.avatars_dir().join(format!("{uid}.jpg"))
    }

    /// Ensures the `lobby/` and `lobby/avatars/` directories exist with restricted ACLs.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Io`] if directory creation fails.
    pub fn ensure_dirs(&self) -> Result<(), ServerError> {
        fs::create_dir_all(self.avatars_dir())?;
        let _ = restrict_path_to_current_user(&self.root);
        let _ = restrict_path_to_current_user(&self.avatars_dir());
        Ok(())
    }

    /// Loads `known_players.json`, gracefully returning an empty map if absent or corrupt.
    #[must_use]
    pub fn load_profiles(&self) -> BTreeMap<i64, KnownPlayerProfile> {
        let path = self.profiles_file();
        let raw = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) if err.kind() == ErrorKind::NotFound => return BTreeMap::new(),
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "failed to read known_players.json");
                return BTreeMap::new();
            }
        };
        match serde_json::from_str::<BTreeMap<i64, KnownPlayerProfile>>(&raw) {
            Ok(profiles) => profiles,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "known_players.json is corrupted; starting with an empty profile map"
                );
                BTreeMap::new()
            }
        }
    }

    /// Atomically persists `profiles` to `known_players.json` with restrictive ACLs.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on serialization or filesystem write failure.
    pub fn save_profiles(
        &self,
        profiles: &BTreeMap<i64, KnownPlayerProfile>,
    ) -> Result<(), ServerError> {
        self.ensure_dirs()?;
        let mut encoded = serde_json::to_vec_pretty(profiles)
            .map_err(|err| ServerError::Internal(format!("profiles JSON encode failed: {err}")))?;
        encoded.push(b'\n');
        write_atomic(&self.profiles_file(), &encoded)
    }

    /// Validates a JPEG payload (`<= 2 MiB`, JPEG SOI magic), writes it atomically to
    /// `lobby/avatars/<uid>.jpg`, and returns its lowercase hex `SHA-256` digest.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] on invalid/oversized payloads or
    /// [`ServerError::Io`] on filesystem failure.
    pub fn save_avatar(&self, uid: i64, jpeg_bytes: &[u8]) -> Result<String, ServerError> {
        validate_avatar_jpeg(jpeg_bytes)?;
        self.ensure_dirs()?;
        write_atomic(&self.avatar_path(uid), jpeg_bytes)?;
        Ok(sha256_hex(jpeg_bytes))
    }

    /// Removes `lobby/avatars/<uid>.jpg` if present, returning `true` if a file was deleted.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Io`] on unexpected filesystem errors other than `NotFound`.
    pub fn delete_avatar(&self, uid: i64) -> Result<bool, ServerError> {
        match fs::remove_file(self.avatar_path(uid)) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ServerError::Io(err)),
        }
    }

    /// Restores every valid `<uid>.jpg` avatar from disk into `bytevault` and returns
    /// the map of `uid -> sha256_hex`.
    pub fn load_avatars_into(&self, bytevault: &mut ByteVaultServerState) -> BTreeMap<i64, String> {
        let mut loaded = BTreeMap::new();
        let Ok(entries) = fs::read_dir(self.avatars_dir()) else {
            return loaded;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("jpg") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(uid) = stem.parse::<i64>() else {
                continue;
            };
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if validate_avatar_jpeg(&bytes).is_err() {
                tracing::warn!(uid, path = %path.display(), "ignoring invalid stored avatar");
                continue;
            }
            let digest = sha256_hex(&bytes);
            if bytevault.set_picture(uid, bytes).is_ok() {
                loaded.insert(uid, digest);
            }
        }
        loaded
    }
}

/// Validates that `bytes` is a non-empty JPEG within [`MAX_AVATAR_BYTES`].
///
/// # Errors
///
/// Returns [`ServerError::InvalidConfig`] when the image is empty, oversized, or lacks
/// the JPEG SOI header.
pub fn validate_avatar_jpeg(bytes: &[u8]) -> Result<(), ServerError> {
    if bytes.is_empty() {
        return Err(ServerError::InvalidConfig(
            "avatar JPEG payload is empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_AVATAR_BYTES {
        return Err(ServerError::InvalidConfig(format!(
            "avatar JPEG exceeds {MAX_AVATAR_BYTES} bytes ({} bytes)",
            bytes.len()
        )));
    }
    if !bytes.starts_with(&JPEG_MAGIC) {
        return Err(ServerError::InvalidConfig(
            "avatar payload does not start with JPEG SOI magic bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Computes the lowercase hex `SHA-256` digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), ServerError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("data");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServerError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServerError::Io(err));
    }
    let _ = restrict_path_to_current_user(target);
    Ok(())
}
