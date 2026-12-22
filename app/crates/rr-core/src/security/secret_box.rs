//! Authenticated encryption (`ChaCha20-Poly1305`) and persistent [`LocalSecretStore`].

use core::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;
use crate::paths::AppPaths;
use crate::security::acl::restrict_path_to_current_user;

const MAGIC: &[u8; 6] = b"RRSEC1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = MAGIC.len() + NONCE_LEN;

static SECRET_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 256-bit AEAD master key automatically zeroed on drop and redacted in `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; KEY_LEN]);

impl MasterKey {
    /// Generates a fresh 256-bit key from the operating system CSPRNG.
    ///
    /// # Errors
    /// Returns [`CoreError::Crypto`] if CSPRNG generation fails.
    pub fn generate() -> Result<Self, CoreError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|_| CoreError::Crypto("CSPRNG key generation failed"))?;
        Ok(Self(bytes))
    }

    /// Constructs a [`MasterKey`] from raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Encrypts `plaintext` with `ChaCha20-Poly1305`, binding it to `aad` (associated data).
///
/// Wire format: `MAGIC (6 bytes) || nonce (12 bytes) || ciphertext + Poly1305 tag`.
///
/// # Errors
/// Returns [`CoreError::Crypto`] if nonce generation or encryption fails.
pub fn encrypt_with_key(
    key: &MasterKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| CoreError::Crypto("CSPRNG nonce generation failed"))?;

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Crypto("AEAD encryption failed"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Verifies and decrypts a payload produced by [`encrypt_with_key`].
///
/// # Errors
/// Returns [`CoreError::DecryptionFailed`] if the header, key, nonce, AAD, or tag is invalid.
pub fn decrypt_with_key(
    key: &MasterKey,
    sealed: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if sealed.len() < HEADER_LEN || &sealed[..MAGIC.len()] != MAGIC {
        return Err(CoreError::DecryptionFailed);
    }
    let nonce = Nonce::try_from(&sealed[MAGIC.len()..HEADER_LEN])
        .map_err(|_| CoreError::DecryptionFailed)?;
    let ciphertext = &sealed[HEADER_LEN..];

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CoreError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Persistent local secret store backed by a DPAPI-protected (Windows) or `0600` (Linux) master key.
#[derive(Debug)]
pub struct LocalSecretStore {
    key: MasterKey,
}

impl LocalSecretStore {
    /// Opens or initializes the secret store inside `paths.data_dir()`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if directory creation, key protection, or ACL setup fails.
    pub fn open(paths: &AppPaths) -> Result<Self, CoreError> {
        let data_dir = paths.data_dir();
        fs::create_dir_all(&data_dir).map_err(|source| CoreError::Io {
            path: data_dir.clone(),
            source,
        })?;
        restrict_path_to_current_user(&data_dir)?;

        let key_path = master_key_path(&data_dir);
        if key_path.exists() {
            let stored = fs::read(&key_path).map_err(|source| CoreError::Io {
                path: key_path.clone(),
                source,
            })?;
            let key = unprotect_master_key(&stored)?;
            return Ok(Self { key });
        }

        let key = MasterKey::generate()?;
        let protected = protect_master_key(&key)?;
        write_atomic_restricted(&key_path, &protected)?;
        Ok(Self { key })
    }

    /// Encrypts arbitrary bytes under a logical `context` (bound as AEAD associated data).
    ///
    /// # Errors
    /// Returns [`CoreError::Crypto`] if encryption fails.
    pub fn seal(&self, context: &str, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        encrypt_with_key(&self.key, plaintext, context.as_bytes())
    }

    /// Decrypts bytes previously produced by [`Self::seal`] under the same `context`.
    ///
    /// # Errors
    /// Returns [`CoreError::DecryptionFailed`] if integrity or context verification fails.
    pub fn unseal(&self, context: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        decrypt_with_key(&self.key, sealed, context.as_bytes())
    }

    /// Serializes `value` as JSON and seals it under `context`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if serialization or encryption fails.
    pub fn seal_json<T: Serialize>(&self, context: &str, value: &T) -> Result<Vec<u8>, CoreError> {
        let json = Zeroizing::new(serde_json::to_vec(value)?);
        self.seal(context, &json)
    }

    /// Decrypts and deserializes a JSON payload previously produced by [`Self::seal_json`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if decryption or JSON decoding fails.
    pub fn unseal_json<T: DeserializeOwned>(
        &self,
        context: &str,
        sealed: &[u8],
    ) -> Result<T, CoreError> {
        let plain = self.unseal(context, sealed)?;
        Ok(serde_json::from_slice(&plain)?)
    }

    /// Seals and atomically writes `plaintext` to `path` with restrictive permissions.
    ///
    /// # Errors
    /// Returns [`CoreError`] if encryption, file write, rename, or ACL hardening fails.
    pub fn write_secret_file(
        &self,
        path: &Path,
        context: &str,
        plaintext: &[u8],
    ) -> Result<(), CoreError> {
        let sealed = self.seal(context, plaintext)?;
        write_atomic_restricted(path, &sealed)
    }

    /// Reads and decrypts a secret file previously written by [`Self::write_secret_file`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if reading or authenticated decryption fails.
    pub fn read_secret_file(
        &self,
        path: &Path,
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let sealed = fs::read(path).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        self.unseal(context, &sealed)
    }
}

#[cfg(windows)]
fn master_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("master.key.dpapi")
}

#[cfg(not(windows))]
fn master_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("master.key")
}

#[cfg(windows)]
fn protect_master_key(key: &MasterKey) -> Result<Vec<u8>, CoreError> {
    crate::security::dpapi::dpapi_protect(key.as_bytes())
}

#[cfg(not(windows))]
fn protect_master_key(key: &MasterKey) -> Result<Vec<u8>, CoreError> {
    Ok(key.as_bytes().to_vec())
}

#[cfg(windows)]
fn unprotect_master_key(stored: &[u8]) -> Result<MasterKey, CoreError> {
    let raw = crate::security::dpapi::dpapi_unprotect(stored)?;
    let arr: [u8; KEY_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::DecryptionFailed)?;
    Ok(MasterKey::from_bytes(arr))
}

#[cfg(not(windows))]
fn unprotect_master_key(stored: &[u8]) -> Result<MasterKey, CoreError> {
    let arr: [u8; KEY_LEN] = stored.try_into().map_err(|_| CoreError::DecryptionFailed)?;
    Ok(MasterKey::from_bytes(arr))
}

fn write_atomic_restricted(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| CoreError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let seq = SECRET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp = parent.join(format!(".secret.{pid}.{seq}.tmp"));

    let write_res = (|| -> Result<(), CoreError> {
        let mut file = File::create(&tmp).map_err(|source| CoreError::Io {
            path: tmp.clone(),
            source,
        })?;
        file.write_all(bytes).map_err(|source| CoreError::Io {
            path: tmp.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| CoreError::Io {
            path: tmp.clone(),
            source,
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(source) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    restrict_path_to_current_user(path)?;
    Ok(())
}
