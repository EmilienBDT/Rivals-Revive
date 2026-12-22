//! WASM-calibrated `Argon2id` password hashing and constant-time PHC verification
//! for private server passwords stored in Cloudflare KV.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use rr_api_types::validate_password;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::http::WorkerError;

const SALT_LEN: usize = 16;
const MIN_SALT_LEN: usize = 8;
const MIN_MEMORY_KIB: u32 = 256;
const MAX_MEMORY_KIB: u32 = 4_096;
const MIN_TIME_COST: u32 = 1;
const MAX_TIME_COST: u32 = 4;
const REQUIRED_PARALLELISM: u32 = 1;
const REQUIRED_OUTPUT_LEN: usize = 32;

/// `Argon2id` cost parameters bounded strictly for Cloudflare Workers WASM budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmArgon2Params {
    /// Memory cost in KiB (`256..=4_096`).
    pub m_cost_kib: u32,
    /// Iteration count (`1..=4`).
    pub t_cost: u32,
    /// Parallelism lanes (must be `1` in single-threaded WASM isolates).
    pub p_cost: u32,
    /// Derived hash length in bytes (must be `32`).
    pub output_len: usize,
}

impl WasmArgon2Params {
    /// Default parameters calibrated for Cloudflare Workers (`1 MiB`, `t=2`, `p=1`, `32 B`).
    #[must_use]
    pub const fn worker_default() -> Self {
        Self {
            m_cost_kib: 1_024,
            t_cost: 2,
            p_cost: REQUIRED_PARALLELISM,
            output_len: REQUIRED_OUTPUT_LEN,
        }
    }

    /// Lightweight parameters intended strictly for fast unit/integration tests.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: MIN_MEMORY_KIB,
            t_cost: MIN_TIME_COST,
            p_cost: REQUIRED_PARALLELISM,
            output_len: REQUIRED_OUTPUT_LEN,
        }
    }

    fn validate(self) -> Result<Params, WorkerError> {
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.m_cost_kib)
            || !(MIN_TIME_COST..=MAX_TIME_COST).contains(&self.t_cost)
            || self.p_cost != REQUIRED_PARALLELISM
            || self.output_len != REQUIRED_OUTPUT_LEN
        {
            return Err(WorkerError::Internal(
                "argon2id parameters outside safe WASM bounds".to_owned(),
            ));
        }
        Params::new(
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            Some(self.output_len),
        )
        .map_err(|_| WorkerError::Internal("invalid argon2id parameters".to_owned()))
    }
}

/// Hashes `password` using [`WasmArgon2Params::worker_default`] and a fresh CSPRNG salt.
///
/// # Errors
///
/// Returns [`WorkerError::BadRequest`] if the password fails shared validation, or
/// [`WorkerError::Internal`] if randomness generation or hashing fails.
pub fn hash_password(password: &str) -> Result<String, WorkerError> {
    hash_password_with_params(password, WasmArgon2Params::worker_default())
}

/// Hashes `password` with explicit [`WasmArgon2Params`] into a standard PHC string.
///
/// # Errors
///
/// Returns [`WorkerError::BadRequest`] for invalid passwords or [`WorkerError::Internal`]
/// when parameters exceed safe WASM limits, CSPRNG fails, or derivation fails.
pub fn hash_password_with_params(
    password: &str,
    params: WasmArgon2Params,
) -> Result<String, WorkerError> {
    validate_password(password)?;
    let checked = params.validate()?;

    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt)
        .map_err(|_| WorkerError::Internal("CSPRNG salt generation failed".to_owned()))?;

    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, checked);
    let mut digest = Zeroizing::new(vec![0u8; params.output_len]);
    argon
        .hash_password_into(password.as_bytes(), &salt, &mut digest)
        .map_err(|_| WorkerError::Internal("argon2id hashing failed".to_owned()))?;

    let salt_b64 = STANDARD_NO_PAD.encode(salt);
    let hash_b64 = STANDARD_NO_PAD.encode(&*digest);
    Ok(format!(
        "$argon2id$v=19$m={},t={},p={}${salt_b64}${hash_b64}",
        params.m_cost_kib, params.t_cost, params.p_cost
    ))
}

/// Verifies `password` against a PHC-encoded `Argon2id` hash in constant time,
/// enforcing strict WASM cost bounds to prevent `DoS` from malformed records.
///
/// # Errors
///
/// Returns [`WorkerError::Internal`] if `phc_hash` is malformed, exceeds WASM cost bounds,
/// or derivation fails.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, WorkerError> {
    let parsed = parse_phc(phc_hash)?;
    let checked = parsed.params.validate()?;

    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, checked);
    let mut computed = Zeroizing::new(vec![0u8; parsed.expected.len()]);
    argon
        .hash_password_into(password.as_bytes(), &parsed.salt, &mut computed)
        .map_err(|_| WorkerError::Internal("argon2id verification failed".to_owned()))?;

    Ok(bool::from(
        computed.as_slice().ct_eq(parsed.expected.as_slice()),
    ))
}

struct ParsedPhc {
    params: WasmArgon2Params,
    salt: Vec<u8>,
    expected: Zeroizing<Vec<u8>>,
}

fn parse_phc(phc: &str) -> Result<ParsedPhc, WorkerError> {
    let invalid = || WorkerError::Internal("invalid PHC password hash".to_owned());
    let mut parts = phc.split('$');
    let empty = parts.next().ok_or_else(invalid)?;
    let alg = parts.next().ok_or_else(invalid)?;
    let ver = parts.next().ok_or_else(invalid)?;
    let cost_str = parts.next().ok_or_else(invalid)?;
    let salt_b64 = parts.next().ok_or_else(invalid)?;
    let hash_b64 = parts.next().ok_or_else(invalid)?;

    if !empty.is_empty() || alg != "argon2id" || ver != "v=19" || parts.next().is_some() {
        return Err(invalid());
    }

    let mut m_cost = None;
    let mut t_cost = None;
    let mut p_cost = None;
    for pair in cost_str.split(',') {
        let (k, v) = pair.split_once('=').ok_or_else(invalid)?;
        let parsed: u32 = v.parse().map_err(|_| invalid())?;
        match k {
            "m" if m_cost.is_none() => m_cost = Some(parsed),
            "t" if t_cost.is_none() => t_cost = Some(parsed),
            "p" if p_cost.is_none() => p_cost = Some(parsed),
            _ => return Err(invalid()),
        }
    }

    let salt = STANDARD_NO_PAD.decode(salt_b64).map_err(|_| invalid())?;
    let expected = Zeroizing::new(STANDARD_NO_PAD.decode(hash_b64).map_err(|_| invalid())?);

    if salt.len() < MIN_SALT_LEN {
        return Err(invalid());
    }

    let params = WasmArgon2Params {
        m_cost_kib: m_cost.ok_or_else(invalid)?,
        t_cost: t_cost.ok_or_else(invalid)?,
        p_cost: p_cost.ok_or_else(invalid)?,
        output_len: expected.len(),
    };

    Ok(ParsedPhc {
        params,
        salt,
        expected,
    })
}
