//! Persistent `iroh` cryptographic identity (`SecretKey`) protected by
//! `DPAPI` (Windows) or `0600` POSIX permissions (Linux) via `rr-core`.

use std::str::FromStr;

use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey};
use rr_api_types::{IrohEndpointInfo, validate_iroh_endpoint_id};
use rr_core::{AppPaths, LocalSecretStore};
use zeroize::Zeroizing;

use crate::error::NetworkError;

/// File name under `AppPaths::data_dir()` storing the encrypted `iroh` `SecretKey`.
pub const IROH_KEY_FILENAME: &str = "iroh_secret.key";
/// AEAD associated data context binding the encrypted `iroh` identity file.
pub const IROH_KEY_CONTEXT: &str = "rivals-revive:iroh-secret-key:v1";
/// Byte length of an Ed25519 `iroh` `SecretKey`.
const SECRET_KEY_LEN: usize = 32;

/// Generates a fresh Ed25519 `iroh` [`SecretKey`] using the OS CSPRNG.
///
/// # Errors
///
/// Returns [`NetworkError::KeyCorrupt`] if OS random byte generation fails.
pub fn generate_secret_key() -> Result<SecretKey, NetworkError> {
    let mut raw = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    getrandom::fill(&mut *raw)
        .map_err(|err| NetworkError::KeyCorrupt(format!("CSPRNG failed: {err}")))?;
    Ok(SecretKey::from_bytes(&raw))
}

/// Loads the persistent encrypted `iroh` [`SecretKey`] from `paths.data_dir()`,
/// generating and storing a new one if absent.
///
/// # Errors
///
/// Returns [`NetworkError`] if opening the secret store, decrypting, or saving fails.
pub fn load_or_generate_secret_key(paths: &AppPaths) -> Result<SecretKey, NetworkError> {
    let store = LocalSecretStore::open(paths)?;
    let key_path = paths.data_dir().join(IROH_KEY_FILENAME);

    if key_path.exists() {
        let plain = store.read_secret_file(&key_path, IROH_KEY_CONTEXT)?;
        if plain.len() != SECRET_KEY_LEN {
            return Err(NetworkError::KeyCorrupt(format!(
                "expected {SECRET_KEY_LEN} bytes, got {}",
                plain.len()
            )));
        }
        let mut bytes = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        bytes.copy_from_slice(&plain);
        return Ok(SecretKey::from_bytes(&bytes));
    }

    let secret = generate_secret_key()?;
    let raw = Zeroizing::new(secret.to_bytes());
    store.write_secret_file(&key_path, IROH_KEY_CONTEXT, raw.as_slice())?;
    Ok(secret)
}

/// Parses and validates a canonical 64-character hex `iroh` [`EndpointId`].
///
/// # Errors
///
/// Returns [`NetworkError::InvalidEndpointId`] if validation or parsing fails.
pub fn parse_endpoint_id(hex: &str) -> Result<EndpointId, NetworkError> {
    validate_iroh_endpoint_id(hex)
        .map_err(|err| NetworkError::InvalidEndpointId(err.to_string()))?;
    EndpointId::from_str(hex).map_err(|err| NetworkError::InvalidEndpointId(err.to_string()))
}

/// Formats an `iroh` [`EndpointId`] as its canonical lowercase hex string.
#[must_use]
pub fn format_endpoint_id(id: EndpointId) -> String {
    id.to_string()
}

/// Converts a validated directory [`IrohEndpointInfo`] into an `iroh` [`EndpointAddr`].
///
/// # Errors
///
/// Returns [`NetworkError::InvalidEndpointId`] or [`NetworkError::InvalidRelayUrl`]
/// if `info` fails validation.
pub fn endpoint_addr_from_info(info: &IrohEndpointInfo) -> Result<EndpointAddr, NetworkError> {
    info.validate()
        .map_err(|err| NetworkError::InvalidEndpointId(err.to_string()))?;
    let id = parse_endpoint_id(&info.endpoint_id)?;
    let mut addr = EndpointAddr::new(id);
    if let Some(relay_str) = &info.relay_url {
        let relay = RelayUrl::from_str(relay_str)
            .map_err(|err| NetworkError::InvalidRelayUrl(err.to_string()))?;
        addr = addr.with_relay_url(relay);
    }
    Ok(addr)
}
