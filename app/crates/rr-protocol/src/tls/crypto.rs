//! `TLS 1.0/1.1` cryptographic primitives: `RC4` stream cipher, `P_MD5 XOR P_SHA1` PRF,
//! `HMAC-SHA1` record authentication, and constant-time equality checks.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{MAC_LEN, RC4_KEY_LEN};

type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;

/// Stateful `RC4-128` stream cipher zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Rc4State {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl fmt::Debug for Rc4State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rc4State([REDACTED])")
    }
}

impl Rc4State {
    /// Initializes an `RC4` state via the key-scheduling algorithm (KSA).
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = u8::try_from(idx).unwrap_or(0);
        }
        if !key.is_empty() {
            let mut j = 0u8;
            for i in 0..256usize {
                j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
                s.swap(i, usize::from(j));
            }
        }
        Self { s, i: 0, j: 0 }
    }

    /// XORs `data` in place with the next bytes from the `RC4` keystream.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            let i = usize::from(self.i);
            self.j = self.j.wrapping_add(self.s[i]);
            let j = usize::from(self.j);
            self.s.swap(i, j);
            let k = self.s[usize::from(self.s[i].wrapping_add(self.s[j]))];
            *byte ^= k;
        }
    }

    /// Encrypts or decrypts `data` into a newly allocated buffer.
    #[must_use]
    pub fn crypt(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        self.apply_keystream(&mut out);
        out
    }
}

fn p_hash<M>(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8>
where
    M: Mac + KeyInit,
{
    let mut out = Vec::with_capacity(out_len);
    let mut a = seed.to_vec();
    while out.len() < out_len {
        let Ok(mut mac_a) = M::new_from_slice(secret) else {
            break;
        };
        mac_a.update(&a);
        a = mac_a.finalize().into_bytes().to_vec();

        let Ok(mut mac_out) = M::new_from_slice(secret) else {
            break;
        };
        mac_out.update(&a);
        mac_out.update(seed);
        out.extend_from_slice(&mac_out.finalize().into_bytes());
    }
    out.truncate(out_len);
    out
}

/// `TLS 1.0/1.1` pseudorandom function: `P_MD5(S1, label || seed) XOR P_SHA1(S2, label || seed)`.
#[must_use]
pub fn prf_tls10(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Zeroizing<Vec<u8>> {
    let half = secret.len().div_ceil(2);
    let s1 = &secret[..half];
    let s2 = &secret[secret.len().saturating_sub(half)..];

    let mut combined_seed = Vec::with_capacity(label.len() + seed.len());
    combined_seed.extend_from_slice(label);
    combined_seed.extend_from_slice(seed);

    let md5_bytes = Zeroizing::new(p_hash::<HmacMd5>(s1, &combined_seed, out_len));
    let sha1_bytes = Zeroizing::new(p_hash::<HmacSha1>(s2, &combined_seed, out_len));

    let mut out = Zeroizing::new(vec![0u8; out_len]);
    for (slot, (m, s)) in out.iter_mut().zip(md5_bytes.iter().zip(sha1_bytes.iter())) {
        *slot = m ^ s;
    }
    out
}

/// Derived `TLS 1.1` `RC4-128` session keys and master secret (redacted and zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TlsKeyBlock {
    /// 48-byte negotiated master secret.
    pub master_secret: [u8; 48],
    /// Client-to-server `HMAC-SHA1` MAC key.
    pub client_mac: [u8; MAC_LEN],
    /// Server-to-client `HMAC-SHA1` MAC key.
    pub server_mac: [u8; MAC_LEN],
    /// Client-to-server `RC4-128` encryption key.
    pub client_key: [u8; RC4_KEY_LEN],
    /// Server-to-client `RC4-128` encryption key.
    pub server_key: [u8; RC4_KEY_LEN],
}

impl fmt::Debug for TlsKeyBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsKeyBlock([REDACTED])")
    }
}

impl TlsKeyBlock {
    /// Derives the master secret and directional `RC4`/`HMAC-SHA1` keys from the handshake values.
    #[must_use]
    pub fn derive(pre_master: &[u8], client_random: &[u8; 32], server_random: &[u8; 32]) -> Self {
        let mut master_seed = [0u8; 64];
        master_seed[..32].copy_from_slice(client_random);
        master_seed[32..].copy_from_slice(server_random);
        let master_vec = prf_tls10(pre_master, b"master secret", &master_seed, 48);
        let mut master_secret = [0u8; 48];
        master_secret.copy_from_slice(&master_vec);

        let mut key_seed = [0u8; 64];
        key_seed[..32].copy_from_slice(server_random);
        key_seed[32..].copy_from_slice(client_random);
        let block = prf_tls10(
            &master_secret,
            b"key expansion",
            &key_seed,
            2 * MAC_LEN + 2 * RC4_KEY_LEN,
        );

        let mut pos = 0usize;
        let mut client_mac = [0u8; MAC_LEN];
        client_mac.copy_from_slice(&block[pos..pos + MAC_LEN]);
        pos += MAC_LEN;

        let mut server_mac = [0u8; MAC_LEN];
        server_mac.copy_from_slice(&block[pos..pos + MAC_LEN]);
        pos += MAC_LEN;

        let mut client_key = [0u8; RC4_KEY_LEN];
        client_key.copy_from_slice(&block[pos..pos + RC4_KEY_LEN]);
        pos += RC4_KEY_LEN;

        let mut server_key = [0u8; RC4_KEY_LEN];
        server_key.copy_from_slice(&block[pos..pos + RC4_KEY_LEN]);

        Self {
            master_secret,
            client_mac,
            server_mac,
            client_key,
            server_key,
        }
    }
}

/// Computes the 12-byte `TLS 1.0/1.1` `Finished.verify_data` over the handshake transcript.
#[must_use]
pub fn finished_verify_data(master_secret: &[u8; 48], label: &[u8], transcript: &[u8]) -> [u8; 12] {
    let md5_sum = Md5::digest(transcript);
    let sha1_sum = Sha1::digest(transcript);
    let mut seed = [0u8; 36];
    seed[..16].copy_from_slice(&md5_sum);
    seed[16..].copy_from_slice(&sha1_sum);

    let out = prf_tls10(master_secret, label, &seed, 12);
    let mut verify = [0u8; 12];
    verify.copy_from_slice(&out);
    verify
}

/// Computes the `TLS 1.0/1.1` record `HMAC-SHA1` over `seq || type || version || length || body`.
#[must_use]
pub fn record_mac_sha1(
    mac_key: &[u8; MAC_LEN],
    seq: u64,
    record_type: u8,
    version: u16,
    body: &[u8],
) -> [u8; MAC_LEN] {
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8] = record_type;
    header[9..11].copy_from_slice(&version.to_be_bytes());
    let len_u16 = u16::try_from(body.len()).unwrap_or(u16::MAX);
    header[11..13].copy_from_slice(&len_u16.to_be_bytes());

    let mut out = [0u8; MAC_LEN];
    if let Ok(mut mac) = HmacSha1::new_from_slice(mac_key) {
        mac.update(&header);
        mac.update(body);
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}

/// Constant-time byte-slice comparison using `subtle::ConstantTimeEq`.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}
