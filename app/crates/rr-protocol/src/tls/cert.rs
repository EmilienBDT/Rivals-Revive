//! Pure-Rust local `OTG3` `X.509` certificate generator and RSA identity store.
//!
//! Generates a per-machine RSA keypair and an `X.509` v3 leaf certificate issued
//! under a throwaway CA carrying the exact EA `OTG3 Certificate Authority` DN
//! (`PrintableString`, email as `IA5String`), with both signature algorithm OID
//! occurrences patched to `rsaEncryption` (`1.2.840.113549.1.1.1`) to satisfy
//! old `ProtoSSL`'s `iHashSize = 0` check without external `openssl` binaries.

use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rr_core::restrict_path_to_current_user;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, LineEnding};
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use sha1::{Digest as _, Sha1};
use zeroize::Zeroizing;

use crate::ProtocolError;

/// Default Common Name matching the EA redirector table.
pub const DEFAULT_CN: &str = "gosredirector.ea.com";

/// Default RSA modulus size matching the original EA certificate accepted by `ProtoSSL`.
pub const DEFAULT_RSA_BITS: usize = 1024;

/// Default certificate lifetime in days (~20 years).
pub const DEFAULT_VALIDITY_DAYS: u32 = 7_300;

/// Cosmetic serial number matching EA's original leaf certificate (`0x03C2`).
pub const LEAF_SERIAL: u64 = 962;

/// Target OID content bytes: `rsaEncryption` (`1.2.840.113549.1.1.1`).
pub const OID_RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Known RSA signature algorithm OID content bytes replaced during patching.
pub const SIG_OIDS: &[(&str, [u8; 9])] = &[
    (
        "sha256WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    ),
    (
        "sha1WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
    ),
    (
        "md5WithRSA",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04],
    ),
];

const OID_C: &[u32] = &[2, 5, 4, 6];
const OID_ST: &[u32] = &[2, 5, 4, 8];
const OID_L: &[u32] = &[2, 5, 4, 7];
const OID_O: &[u32] = &[2, 5, 4, 10];
const OID_OU: &[u32] = &[2, 5, 4, 11];
const OID_CN: &[u32] = &[2, 5, 4, 3];
const OID_EMAIL: &[u32] = &[1, 2, 840, 113_549, 1, 9, 1];
const OID_RSA_ARCS: &[u32] = &[1, 2, 840, 113_549, 1, 1, 1];
const OID_SHA256_RSA_ARCS: &[u32] = &[1, 2, 840, 113_549, 1, 1, 11];
const OID_BASIC_CONSTRAINTS: &[u32] = &[2, 5, 29, 19];
const OID_SKI: &[u32] = &[2, 5, 29, 14];
const OID_AKI: &[u32] = &[2, 5, 29, 35];

const DER_NULL: &[u8] = &[0x05, 0x00];
const SECONDS_PER_DAY: u64 = 86_400;

/// Returns the exact `DER`-encoded `OTG3 Certificate Authority` issuer DN expected by `ProtoSSL`.
#[must_use]
pub fn encoded_otg3_issuer_der() -> Vec<u8> {
    der_name(&[
        (OID_CN, "OTG3 Certificate Authority", false),
        (OID_C, "US", false),
        (OID_ST, "California", false),
        (OID_L, "Redwood City", false),
        (OID_O, "Electronic Arts, Inc.", false),
        (OID_OU, "Online Technology Group", false),
        (OID_EMAIL, "dirtysock-contact@ea.com", true),
    ])
}

fn encoded_subject_der(cn: &str) -> Vec<u8> {
    der_name(&[
        (OID_C, "US", false),
        (OID_ST, "California", false),
        (OID_O, "Electronic Arts, Inc.", false),
        (OID_OU, "Global Online Studio", false),
        (OID_CN, cn, false),
    ])
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        // Safe: len < 128 fits in a single byte.
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let raw = len.to_be_bytes();
        let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
        let len_bytes = &raw[first_nz..];
        out.push(0x80 | u8::try_from(len_bytes.len()).unwrap_or(0));
        out.extend_from_slice(len_bytes);
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x30, &body)
}

fn der_uint_bytes(be_bytes: &[u8]) -> Vec<u8> {
    let start = be_bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(be_bytes.len().saturating_sub(1));
    let trimmed = &be_bytes[start..];
    if trimmed.first().is_some_and(|&b| b >= 0x80) {
        let mut padded = Vec::with_capacity(trimmed.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(trimmed);
        der_tlv(0x02, &padded)
    } else if trimmed.is_empty() {
        der_tlv(0x02, &[0x00])
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    if let (Some(&first), Some(&second)) = (arcs.first(), arcs.get(1)) {
        body.push(u8::try_from(40 * first + second).unwrap_or(0));
        for &arc in &arcs[2..] {
            let mut val = arc;
            let mut rev = Vec::with_capacity(5);
            rev.push(u8::try_from(val & 0x7F).unwrap_or(0));
            while val > 0x7F {
                val >>= 7;
                rev.push(0x80 | u8::try_from(val & 0x7F).unwrap_or(0));
            }
            for byte in rev.into_iter().rev() {
                body.push(byte);
            }
        }
    }
    der_tlv(0x06, &body)
}

fn der_name(pairs: &[(&[u32], &str, bool)]) -> Vec<u8> {
    let mut body = Vec::new();
    for &(oid, value, is_ia5) in pairs {
        let oid_tlv = der_oid(oid);
        let str_tag = if is_ia5 { 0x16 } else { 0x13 };
        let val_tlv = der_tlv(str_tag, value.as_bytes());
        let attr_seq = der_seq(&[&oid_tlv, &val_tlv]);
        let rdn = der_tlv(0x31, &attr_seq);
        body.extend_from_slice(&rdn);
    }
    der_tlv(0x30, &body)
}

fn civil_from_days(days_since_epoch: i64) -> (i32, u32, u32) {
    // Howard Hinnant's proleptic Gregorian calendar algorithm.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        i32::try_from(year).unwrap_or(1970),
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn der_time(unix_secs: u64) -> Vec<u8> {
    let days = i64::try_from(unix_secs / SECONDS_PER_DAY).unwrap_or(0);
    let rem = unix_secs % SECONDS_PER_DAY;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    if year < 2050 {
        let yy = year.rem_euclid(100);
        let text = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x17, text.as_bytes())
    } else {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x18, text.as_bytes())
    }
}

fn der_extension(oid: &[u32], value: &[u8], critical: bool) -> Vec<u8> {
    let oid_tlv = der_oid(oid);
    let octet = der_tlv(0x04, value);
    if critical {
        der_seq(&[&oid_tlv, &[0x01, 0x01, 0xff], &octet])
    } else {
        der_seq(&[&oid_tlv, &octet])
    }
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let encoded = BASE64_STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn public_key_id(public_key: &PublicKey) -> Result<[u8; 20], ProtocolError> {
    let pkcs1 = public_key
        .to_pkcs1_der()
        .map_err(|err| ProtocolError::CertGeneration(format!("RSAPublicKey DER failed: {err}")))?;
    let digest = Sha1::digest(pkcs1.as_bytes());
    let mut id = [0u8; 20];
    id.copy_from_slice(&digest);
    Ok(id)
}

fn build_certificate(
    serial_be: &[u8],
    issuer: &[u8],
    subject: &[u8],
    subject_key: &PublicKey,
    not_before_secs: u64,
    not_after_secs: u64,
    extensions: &[Vec<u8>],
    signer: &PrivateKey,
) -> Result<Vec<u8>, ProtocolError> {
    let sig_alg = der_seq(&[&der_oid(OID_SHA256_RSA_ARCS), DER_NULL]);
    let rsa_alg = der_seq(&[&der_oid(OID_RSA_ARCS), DER_NULL]);
    let pub_pkcs1 = subject_key
        .to_pkcs1_der()
        .map_err(|err| ProtocolError::CertGeneration(format!("encode public key: {err}")))?;
    let mut bit_str_body = Vec::with_capacity(pub_pkcs1.as_bytes().len() + 1);
    bit_str_body.push(0x00);
    bit_str_body.extend_from_slice(pub_pkcs1.as_bytes());
    let spki = der_seq(&[&rsa_alg, &der_tlv(0x03, &bit_str_body)]);

    let validity = der_seq(&[&der_time(not_before_secs), &der_time(not_after_secs)]);
    let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let ext_seq = der_seq(&ext_refs);
    let ext_ctx = der_tlv(0xA3, &ext_seq);

    let version_v3 = [0xa0, 0x03, 0x02, 0x01, 0x02];
    let serial = der_uint_bytes(serial_be);
    let tbs = der_seq(&[
        &version_v3,
        &serial,
        &sig_alg,
        issuer,
        &validity,
        subject,
        &spki,
        &ext_ctx,
    ]);

    let signature = signer
        .pkcs1v15_sign::<Sha256>(&tbs)
        .map_err(|err| ProtocolError::CertGeneration(format!("RSA signature failed: {err}")))?;
    let mut sig_bits = Vec::with_capacity(signature.len() + 1);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&signature);

    Ok(der_seq(&[&tbs, &sig_alg, &der_tlv(0x03, &sig_bits)]))
}

fn replace_all(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(haystack.len());
    let mut pos = 0;
    let mut count = 0;
    while pos < haystack.len() {
        if haystack[pos..].starts_with(needle) {
            out.extend_from_slice(replacement);
            pos += needle.len();
            count += 1;
        } else {
            out.push(haystack[pos]);
            pos += 1;
        }
    }
    (out, count)
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    let mut pos = 0;
    let mut count = 0;
    while pos + needle.len() <= haystack.len() {
        if &haystack[pos..pos + needle.len()] == needle {
            count += 1;
            pos += needle.len();
        } else {
            pos += 1;
        }
    }
    count
}

/// Replaces every signature algorithm OID (`sha256WithRSA`, `sha1WithRSA`, `md5WithRSA`)
/// with `rsaEncryption` (`2a 86 48 86 f7 0d 01 01 01`) to trigger old `ProtoSSL`'s
/// `iHashSize = 0` behavior. All variants are 9 bytes long, preserving `DER` offsets.
///
/// # Errors
///
/// Returns [`ProtocolError::CertGeneration`] if no known signature OID is found or
/// post-patch invariants fail.
pub fn patch_signature_oid(der: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut patched = der.to_vec();
    let mut total_hits = 0usize;
    for &(_name, oid) in SIG_OIDS {
        let (next, hits) = replace_all(&patched, &oid, &OID_RSA_ENCRYPTION);
        patched = next;
        total_hits += hits;
    }

    if total_hits < 2 {
        return Err(ProtocolError::CertGeneration(format!(
            "expected at least 2 signature OID occurrences to patch, found {total_hits}"
        )));
    }
    if count_occurrences(&patched, &OID_RSA_ENCRYPTION) < 3 {
        return Err(ProtocolError::CertGeneration(
            "patched DER missing expected rsaEncryption OID occurrences".to_owned(),
        ));
    }
    for &(name, oid) in SIG_OIDS {
        if count_occurrences(&patched, &oid) > 0 {
            return Err(ProtocolError::CertGeneration(format!(
                "source signature OID '{name}' still present after patch"
            )));
        }
    }

    Ok(patched)
}

fn read_der_tlv(buf: &[u8], pos: usize) -> Result<(u8, &[u8], usize), ProtocolError> {
    let &tag = buf
        .get(pos)
        .ok_or(ProtocolError::InvalidHandshakeMessage("truncated DER tag"))?;
    let &first_len = buf
        .get(pos + 1)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "truncated DER length",
        ))?;
    let (length, body_start) = if first_len & 0x80 == 0 {
        (usize::from(first_len), pos + 2)
    } else {
        let count = usize::from(first_len & 0x7F);
        if count == 0 || count > std::mem::size_of::<usize>() {
            return Err(ProtocolError::InvalidHandshakeMessage(
                "invalid DER length encoding",
            ));
        }
        let len_end = pos + 2 + count;
        let len_slice = buf
            .get(pos + 2..len_end)
            .ok_or(ProtocolError::InvalidHandshakeMessage(
                "truncated DER long length",
            ))?;
        let mut val = 0usize;
        for &b in len_slice {
            val = (val << 8) | usize::from(b);
        }
        (val, len_end)
    };
    let body_end = body_start
        .checked_add(length)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "DER length overflow",
        ))?;
    let body = buf
        .get(body_start..body_end)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "truncated DER element body",
        ))?;
    Ok((tag, body, body_end))
}

/// Extracts the RSA [`PublicKey`] from an `X.509` `DER` certificate's `subjectPublicKeyInfo`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidHandshakeMessage`] or [`ProtocolError::KeyLoad`] if the
/// certificate structure or public key cannot be decoded.
pub fn extract_public_key_from_der_cert(der: &[u8]) -> Result<PublicKey, ProtocolError> {
    let (cert_tag, cert_body, _) = read_der_tlv(der, 0)?;
    if cert_tag != 0x30 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "certificate is not a DER SEQUENCE",
        ));
    }
    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body, 0)?;
    if tbs_tag != 0x30 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "tbsCertificate is not a DER SEQUENCE",
        ));
    }

    let mut pos = 0usize;
    // Skip optional [0] version.
    if tbs_body.get(pos) == Some(&0xA0) {
        let (_, _, next) = read_der_tlv(tbs_body, pos)?;
        pos = next;
    }
    // Skip serial, signature, issuer, validity, subject (5 fields).
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(tbs_body, pos)?;
        pos = next;
    }
    // Next element is subjectPublicKeyInfo (with its full TLV header).
    let (_, _, spki_end) = read_der_tlv(tbs_body, pos)?;
    let spki_der = tbs_body
        .get(pos..spki_end)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "truncated subjectPublicKeyInfo",
        ))?;

    PublicKey::from_public_key_der(spki_der)
        .map_err(|err| ProtocolError::KeyLoad(format!("invalid RSA SPKI: {err}")))
}

fn validate_patched_cert_der(der: &[u8]) -> bool {
    let issuer = encoded_otg3_issuer_der();
    count_occurrences(der, &issuer) > 0
        && count_occurrences(der, &OID_RSA_ENCRYPTION) >= 3
        && SIG_OIDS
            .iter()
            .all(|&(_, oid)| count_occurrences(der, &oid) == 0)
}

/// Local server RSA private key and patched `OTG3` `X.509` certificate pair.
pub struct ServerIdentity {
    private_key: PrivateKey,
    cert_der: Vec<u8>,
    cert_pem: String,
    ca_cert_pem: String,
}

impl fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("private_key", &"[REDACTED]")
            .field("rsa_modulus_bytes", &self.rsa_modulus_bytes())
            .field("cert_der_len", &self.cert_der.len())
            .finish_non_exhaustive()
    }
}

impl ServerIdentity {
    /// Generates a fresh per-machine identity using default EA-compatible parameters
    /// (`CN=gosredirector.ea.com`, RSA-1024, ~20 years validity).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::CertGeneration`] if RSA generation or patching fails.
    pub fn generate_default() -> Result<Self, ProtocolError> {
        Self::generate(DEFAULT_CN, DEFAULT_RSA_BITS, DEFAULT_VALIDITY_DAYS)
    }

    /// Generates a fresh RSA identity and `OTG3`-issued patched `X.509` certificate.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::CertGeneration`] if key generation, signing, or OID patching fails.
    pub fn generate(cn: &str, bits: usize, validity_days: u32) -> Result<Self, ProtocolError> {
        if bits < PublicKey::MIN_SIZE {
            return Err(ProtocolError::CertGeneration(format!(
                "RSA key size {bits} below minimum {}",
                PublicKey::MIN_SIZE
            )));
        }

        let mut rng = getrandom::SysRng;
        let private_key = PrivateKey::new(&mut rng, bits).map_err(|err| {
            ProtocolError::CertGeneration(format!("leaf RSA-{bits} keygen failed: {err}"))
        })?;
        let ca_key = PrivateKey::new(&mut rng, DEFAULT_RSA_BITS)
            .map_err(|err| ProtocolError::CertGeneration(format!("CA keygen failed: {err}")))?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| ProtocolError::CertGeneration(format!("system clock error: {err}")))?
            .as_secs();
        let not_after = now.saturating_add(u64::from(validity_days) * SECONDS_PER_DAY);

        let issuer = encoded_otg3_issuer_der();
        let subject = encoded_subject_der(cn);

        let mut ca_serial = [0u8; 20];
        getrandom::fill(&mut ca_serial)
            .map_err(|err| ProtocolError::CertGeneration(format!("RNG error: {err}")))?;
        ca_serial[0] &= 0x7F;

        let ca_extensions = vec![der_extension(
            OID_BASIC_CONSTRAINTS,
            &der_seq(&[&[0x01, 0x01, 0xff]]),
            true,
        )];
        let ca_der = build_certificate(
            &ca_serial,
            &issuer,
            &issuer,
            ca_key.as_public_key(),
            now,
            not_after,
            &ca_extensions,
            &ca_key,
        )?;

        let ski = public_key_id(private_key.as_public_key())?;
        let aki = public_key_id(ca_key.as_public_key())?;
        let leaf_extensions = vec![
            der_extension(OID_BASIC_CONSTRAINTS, &der_seq(&[]), false),
            der_extension(OID_SKI, &der_tlv(0x04, &ski), false),
            der_extension(OID_AKI, &der_seq(&[&der_tlv(0x80, &aki)]), false),
        ];
        let raw_leaf_der = build_certificate(
            &LEAF_SERIAL.to_be_bytes(),
            &issuer,
            &subject,
            private_key.as_public_key(),
            now,
            not_after,
            &leaf_extensions,
            &ca_key,
        )?;
        let cert_der = patch_signature_oid(&raw_leaf_der)?;
        let cert_pem = der_to_pem("CERTIFICATE", &cert_der);
        let ca_cert_pem = der_to_pem("CERTIFICATE", &ca_der);

        Ok(Self {
            private_key,
            cert_der,
            cert_pem,
            ca_cert_pem,
        })
    }

    /// Loads an existing validated identity from `pki_dir` or generates and persists a new one.
    ///
    /// Restricts `pki_dir` and `server.key` permissions to the current user.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Io`], [`ProtocolError::Core`], or [`ProtocolError::CertGeneration`].
    pub fn load_or_generate(pki_dir: &Path) -> Result<Self, ProtocolError> {
        fs::create_dir_all(pki_dir)?;
        restrict_path_to_current_user(pki_dir)?;

        let key_path = pki_dir.join("server.key");
        let der_path = pki_dir.join("server.der");
        let crt_path = pki_dir.join("server.crt");
        let ca_path = pki_dir.join("ca.crt");

        if key_path.is_file()
            && der_path.is_file()
            && let Ok(key_pem) = fs::read_to_string(&key_path)
            && let Ok(cert_der) = fs::read(&der_path)
            && validate_patched_cert_der(&cert_der)
            && let Ok(private_key) = parse_private_key_pem(&key_pem)
        {
            let cert_pem = fs::read_to_string(&crt_path)
                .unwrap_or_else(|_| der_to_pem("CERTIFICATE", &cert_der));
            let ca_cert_pem = fs::read_to_string(&ca_path).unwrap_or_default();
            return Ok(Self {
                private_key,
                cert_der,
                cert_pem,
                ca_cert_pem,
            });
        }

        let identity = Self::generate_default()?;
        let key_pem = identity
            .private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|err| ProtocolError::CertGeneration(format!("PKCS#8 encode failed: {err}")))?;

        fs::write(&key_path, key_pem.as_bytes())?;
        restrict_path_to_current_user(&key_path)?;
        fs::write(&der_path, &identity.cert_der)?;
        fs::write(&crt_path, identity.cert_pem.as_bytes())?;
        fs::write(&ca_path, identity.ca_cert_pem.as_bytes())?;

        Ok(identity)
    }

    /// Returns the patched `X.509` leaf certificate in `DER` format.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Returns the patched `X.509` leaf certificate in `PEM` format.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Returns the throwaway `OTG3` CA certificate in `PEM` format.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns the RSA public key matching this identity.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.private_key.to_public_key()
    }

    /// Returns the RSA modulus length in bytes (e.g. `128` for RSA-1024).
    #[must_use]
    pub fn rsa_modulus_bytes(&self) -> usize {
        self.private_key.size()
    }

    /// Decrypts a `TLS` `ClientKeyExchange` premaster secret using RSA `PKCS#1` v1.5.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::RsaDecryptFailed`] if padding or decryption fails.
    pub fn decrypt_premaster_pkcs1(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        let plain = self
            .private_key
            .pkcs1v15_decrypt(ciphertext)
            .map_err(|_| ProtocolError::RsaDecryptFailed)?;
        Ok(Zeroizing::new(plain))
    }
}

fn parse_private_key_pem(pem: &str) -> Result<PrivateKey, ProtocolError> {
    if let Ok(key) = PrivateKey::from_pkcs8_pem(pem) {
        return Ok(key);
    }
    PrivateKey::from_pkcs1_pem(pem)
        .map_err(|err| ProtocolError::KeyLoad(format!("invalid RSA private key PEM: {err}")))
}
