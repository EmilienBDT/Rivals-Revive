//! Pure validation and sanitization helpers shared by app and Worker.

use crate::error::ValidationError;

/// Minimum trimmed server name length in characters.
pub const MIN_SERVER_NAME_LEN: usize = 3;

/// Maximum trimmed server name length in characters.
pub const MAX_SERVER_NAME_LEN: usize = 48;

/// Default maximum server player capacity (`0` = unlimited across sessions).
pub const DEFAULT_MAX_PLAYERS: u16 = 0;

/// Strict maximum number of players allowed inside a single `AllDrive` session.
pub const SESSION_MAX_PLAYERS: u16 = 6;

/// Upper bound on configurable total server players matching the `u16` transport ceiling
/// (`0` = unlimited; `1..=65_535` = finite cap).
pub const MAX_CONFIGURABLE_SERVER_PLAYERS: u16 = u16::MAX;

/// Minimum private server password length in characters.
pub const MIN_PASSWORD_LEN: usize = 4;

/// Maximum private server password length in characters.
pub const MAX_PASSWORD_LEN: usize = 128;

/// Maximum player display name length accepted by NFS Rivals (printable ASCII).
pub const MAX_PLAYER_NAME_LEN: usize = 32;

/// Expected hex length of an `iroh` Ed25519 `EndpointId`.
pub const IROH_ENDPOINT_ID_HEX_LEN: usize = 64;

/// Maximum accepted length for a custom `iroh` DERP relay URL.
pub const MAX_RELAY_URL_LEN: usize = 256;

/// Validates a server display name (`3..=48` printable ASCII chars after trim).
///
/// # Errors
/// Returns [`ValidationError::InvalidServerName`] if the trimmed name is out of bounds
/// or contains non-ASCII / control characters.
pub fn validate_server_name(name: &str) -> Result<(), ValidationError> {
    let trimmed = name.trim();
    let len = trimmed.len();
    if !(MIN_SERVER_NAME_LEN..=MAX_SERVER_NAME_LEN).contains(&len) {
        return Err(ValidationError::InvalidServerName);
    }
    if !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(ValidationError::InvalidServerName);
    }
    Ok(())
}

/// Validates a server's maximum player capacity (`0` = unlimited, or `1..=65_535`).
///
/// The `u16` type natively enforces the transport peer-slot ceiling.
///
/// # Errors
/// Returns [`ValidationError::InvalidMaxPlayers`] only if future bounds tighten.
pub const fn validate_max_players(_max_players: u16) -> Result<(), ValidationError> {
    Ok(())
}

/// Returns `true` when the server has a finite cap (`max_players > 0`) and has reached it.
#[must_use]
pub const fn is_server_full(current_players: u16, max_players: u16) -> bool {
    max_players > 0 && current_players >= max_players
}

/// Returns `true` when `current_players` exceeds a finite server cap (`max_players > 0`).
#[must_use]
pub const fn exceeds_server_max(current_players: u16, max_players: u16) -> bool {
    max_players > 0 && current_players > max_players
}

/// Validates a private server password (`4..=128` chars, not blank, no control chars).
///
/// # Errors
/// Returns [`ValidationError::InvalidPassword`] when the password fails any constraint.
pub fn validate_password(password: &str) -> Result<(), ValidationError> {
    let len = password.chars().count();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&len) {
        return Err(ValidationError::InvalidPassword);
    }
    if password.trim().is_empty() || password.chars().any(char::is_control) {
        return Err(ValidationError::InvalidPassword);
    }
    Ok(())
}

/// Validates an `iroh` endpoint identifier (exact 64-character ASCII hex string).
///
/// # Errors
/// Returns [`ValidationError::InvalidEndpointId`] when the identifier is malformed.
pub fn validate_iroh_endpoint_id(id: &str) -> Result<(), ValidationError> {
    if id.len() != IROH_ENDPOINT_ID_HEX_LEN || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidEndpointId);
    }
    Ok(())
}

/// Validates an optional custom `iroh` relay URL (`https://...`, no whitespace).
///
/// # Errors
/// Returns [`ValidationError::InvalidRelayUrl`] if the URL is not HTTPS or malformed.
pub fn validate_relay_url(url: &str) -> Result<(), ValidationError> {
    const HTTPS_PREFIX: &str = "https://";
    if url.len() <= HTTPS_PREFIX.len() || url.len() > MAX_RELAY_URL_LEN {
        return Err(ValidationError::InvalidRelayUrl);
    }
    if !url.starts_with(HTTPS_PREFIX) || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ValidationError::InvalidRelayUrl);
    }
    Ok(())
}

/// Folds common Latin diacritics into printable ASCII and truncates to `32` chars.
///
/// Matches the character constraint enforced by the NFS Rivals client roster.
///
/// # Errors
/// Returns [`ValidationError::InvalidPlayerName`] if nothing printable remains.
pub fn sanitize_player_name(raw: &str) -> Result<String, ValidationError> {
    let mut out = String::with_capacity(raw.len().min(MAX_PLAYER_NAME_LEN));
    for ch in raw.trim().chars() {
        let folded = fold_latin_char(ch);
        if let Some(ascii) = folded {
            if out.len() >= MAX_PLAYER_NAME_LEN {
                break;
            }
            out.push(ascii);
        }
    }
    let cleaned = out.trim().to_string();
    if cleaned.is_empty() {
        return Err(ValidationError::InvalidPlayerName);
    }
    Ok(cleaned)
}

fn fold_latin_char(ch: char) -> Option<char> {
    if ch.is_ascii() {
        let byte = ch as u8;
        return (0x20..=0x7E).contains(&byte).then_some(ch);
    }
    match ch {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => Some('a'),
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' => Some('A'),
        'ç' | 'ć' | 'č' => Some('c'),
        'Ç' | 'Ć' | 'Č' => Some('C'),
        'è' | 'é' | 'ê' | 'ë' => Some('e'),
        'È' | 'É' | 'Ê' | 'Ë' => Some('E'),
        'ì' | 'í' | 'î' | 'ï' => Some('i'),
        'Ì' | 'Í' | 'Î' | 'Ï' => Some('I'),
        'ł' => Some('l'),
        'Ł' => Some('L'),
        'ñ' | 'ń' => Some('n'),
        'Ñ' | 'Ń' => Some('N'),
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' => Some('o'),
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' => Some('O'),
        'ù' | 'ú' | 'û' | 'ü' => Some('u'),
        'Ù' | 'Ú' | 'Û' | 'Ü' => Some('U'),
        'ý' | 'ÿ' => Some('y'),
        'Ý' | 'Ÿ' => Some('Y'),
        'ž' | 'ź' | 'ż' => Some('z'),
        'Ž' | 'Ź' | 'Ż' => Some('Z'),
        _ => None,
    }
}
