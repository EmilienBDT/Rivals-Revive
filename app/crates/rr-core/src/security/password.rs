//! Argon2id password hashing and constant-time verification using standard PHC strings.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::CoreError;

const SALT_LEN: usize = 16;
const MIN_MEMORY_KIB: u32 = 1_024;
const MAX_MEMORY_KIB: u32 = 524_288;
const MIN_TIME_COST: u32 = 1;
const MAX_TIME_COST: u32 = 16;
const MIN_PARALLELISM: u32 = 1;
const MAX_PARALLELISM: u32 = 8;
const MIN_OUTPUT_LEN: usize = 16;
const MAX_OUTPUT_LEN: usize = 64;

/// Tunable Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (desktop default: `65_536` = 64 MiB).
    pub m_cost_kib: u32,
    /// Number of iterations.
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub p_cost: u32,
    /// Derived hash length in bytes.
    pub output_len: usize,
}

impl Argon2Params {
    /// Recommended desktop parameters (64 MiB, 3 iterations, 1 lane, 32-byte digest).
    #[must_use]
    pub const fn desktop_default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
            output_len: 32,
        }
    }

    /// OWASP interactive minimum parameters for short-lived in-memory session passwords.
    #[must_use]
    pub const fn session_default() -> Self {
        Self {
            m_cost_kib: 19_456,
            t_cost: 2,
            p_cost: 1,
            output_len: 32,
        }
    }

    /// Lightweight parameters intended strictly for fast unit/integration tests.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 4_096,
            t_cost: 1,
            p_cost: 1,
            output_len: 32,
        }
    }

    fn validate(self) -> Result<Params, CoreError> {
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.m_cost_kib)
            || !(MIN_TIME_COST..=MAX_TIME_COST).contains(&self.t_cost)
            || !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&self.p_cost)
            || !(MIN_OUTPUT_LEN..=MAX_OUTPUT_LEN).contains(&self.output_len)
        {
            return Err(CoreError::Crypto("argon2id parameters out of safe bounds"));
        }
        Params::new(
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            Some(self.output_len),
        )
        .map_err(|_| CoreError::Crypto("invalid argon2id parameters"))
    }
}

const SESSION_PASSWORD_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const SESSION_PASSWORD_LEN: usize = 8;

/// Generates a random 8-character unambiguous uppercase session password from the OS CSPRNG.
///
/// # Errors
/// Returns [`CoreError::Crypto`] if OS randomness generation fails.
pub fn generate_session_password() -> Result<String, CoreError> {
    let mut raw = [0u8; SESSION_PASSWORD_LEN];
    getrandom::fill(&mut raw).map_err(|_| CoreError::Crypto("CSPRNG password generation failed"))?;
    let mut out = String::with_capacity(SESSION_PASSWORD_LEN);
    for byte in raw {
        out.push(char::from(SESSION_PASSWORD_ALPHABET[(byte & 0x1F) as usize]));
    }
    Ok(out)
}

/// Hashes `password` with Argon2id using [`Argon2Params::desktop_default`] and a fresh CSPRNG salt.
///
/// # Errors
/// Returns [`CoreError::Crypto`] if OS randomness or key derivation fails.
pub fn hash_password(password: &str) -> Result<String, CoreError> {
    hash_password_with_params(password, Argon2Params::desktop_default())
}

/// Hashes `password` with explicit [`Argon2Params`] and encodes the result as a PHC string.
///
/// # Errors
/// Returns [`CoreError::Crypto`] if parameters are unsafe, RNG fails, or Argon2id fails.
pub fn hash_password_with_params(
    password: &str,
    params: Argon2Params,
) -> Result<String, CoreError> {
    let checked = params.validate()?;
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| CoreError::Crypto("CSPRNG salt generation failed"))?;

    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, checked);
    let mut digest = Zeroizing::new(vec![0u8; params.output_len]);
    argon
        .hash_password_into(password.as_bytes(), &salt, &mut digest)
        .map_err(|_| CoreError::Crypto("argon2id hashing failed"))?;

    let salt_b64 = STANDARD_NO_PAD.encode(salt);
    let hash_b64 = STANDARD_NO_PAD.encode(&*digest);
    Ok(format!(
        "$argon2id$v=19$m={},t={},p={}${salt_b64}${hash_b64}",
        params.m_cost_kib, params.t_cost, params.p_cost
    ))
}

/// Verifies `password` against a PHC-encoded Argon2id hash in constant time.
///
/// # Errors
/// Returns [`CoreError::InvalidHashFormat`] if `phc_hash` is malformed or outside safe bounds,
/// or [`CoreError::Crypto`] if Argon2id computation fails.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, CoreError> {
    let parsed = parse_phc(phc_hash)?;
    let checked = parsed.params.validate()?;

    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, checked);
    let mut computed = Zeroizing::new(vec![0u8; parsed.expected.len()]);
    argon
        .hash_password_into(password.as_bytes(), &parsed.salt, &mut computed)
        .map_err(|_| CoreError::Crypto("argon2id verification failed"))?;

    Ok(bool::from(
        computed.as_slice().ct_eq(parsed.expected.as_slice()),
    ))
}

struct ParsedPhc {
    params: Argon2Params,
    salt: Vec<u8>,
    expected: Zeroizing<Vec<u8>>,
}

fn parse_phc(phc: &str) -> Result<ParsedPhc, CoreError> {
    let mut parts = phc.split('$');
    let empty = parts.next().ok_or(CoreError::InvalidHashFormat)?;
    let alg = parts.next().ok_or(CoreError::InvalidHashFormat)?;
    let ver = parts.next().ok_or(CoreError::InvalidHashFormat)?;
    let cost_str = parts.next().ok_or(CoreError::InvalidHashFormat)?;
    let salt_b64 = parts.next().ok_or(CoreError::InvalidHashFormat)?;
    let hash_b64 = parts.next().ok_or(CoreError::InvalidHashFormat)?;

    if !empty.is_empty() || alg != "argon2id" || ver != "v=19" || parts.next().is_some() {
        return Err(CoreError::InvalidHashFormat);
    }

    let mut m_cost = None;
    let mut t_cost = None;
    let mut p_cost = None;
    for pair in cost_str.split(',') {
        let (k, v) = pair.split_once('=').ok_or(CoreError::InvalidHashFormat)?;
        let parsed: u32 = v.parse().map_err(|_| CoreError::InvalidHashFormat)?;
        match k {
            "m" if m_cost.is_none() => m_cost = Some(parsed),
            "t" if t_cost.is_none() => t_cost = Some(parsed),
            "p" if p_cost.is_none() => p_cost = Some(parsed),
            _ => return Err(CoreError::InvalidHashFormat),
        }
    }

    let salt = STANDARD_NO_PAD
        .decode(salt_b64)
        .map_err(|_| CoreError::InvalidHashFormat)?;
    let expected = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(hash_b64)
            .map_err(|_| CoreError::InvalidHashFormat)?,
    );

    if salt.len() < 8 {
        return Err(CoreError::InvalidHashFormat);
    }

    let params = Argon2Params {
        m_cost_kib: m_cost.ok_or(CoreError::InvalidHashFormat)?,
        t_cost: t_cost.ok_or(CoreError::InvalidHashFormat)?,
        p_cost: p_cost.ok_or(CoreError::InvalidHashFormat)?,
        output_len: expected.len(),
    };
    Ok(ParsedPhc {
        params,
        salt,
        expected,
    })
}

#[cfg(test)]
mod tests {
    use super::generate_session_password;

    #[test]
    fn generated_session_password_is_valid_unambiguous_and_random() {
        const ALLOWED: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let first = generate_session_password().unwrap_or_default();
        let second = generate_session_password().unwrap_or_default();
        assert_eq!(first.len(), 8);
        assert_eq!(second.len(), 8);
        assert!(first.chars().all(|c| ALLOWED.contains(c)));
        assert!(second.chars().all(|c| ALLOWED.contains(c)));
        assert_ne!(first, second);
        assert!(rr_api_types::validate_password(&first).is_ok());
    }
}
