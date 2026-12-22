//! `TLS 1.1` (`0x0302`) `RC4` terminator and pure-Rust `OTG3` certificate generator
//! tailored for *Need for Speed Rivals* (`NFS14.exe` / old `ProtoSSL`).

pub mod cert;
pub mod crypto;
pub mod record;
pub mod server;

use std::time::Duration;

/// `SSL 3.0` wire record version sent by `NFS14.exe` on `ClientHello` only.
pub const VER_SSL30: u16 = 0x0300;

/// `TLS 1.0` version constant.
pub const VER_TLS10: u16 = 0x0301;

/// `TLS 1.1` version constant used on all outgoing records (never echo `0x0300`).
pub const VER_TLS11: u16 = 0x0302;

/// `TLS_RSA_WITH_RC4_128_SHA` cipher suite identifier.
pub const CIPHER_TLS_RSA_WITH_RC4_128_SHA: u16 = 0x0005;

/// TLS `ChangeCipherSpec` record content type.
pub const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;

/// TLS `Alert` record content type.
pub const RECORD_ALERT: u8 = 21;

/// TLS `Handshake` record content type.
pub const RECORD_HANDSHAKE: u8 = 22;

/// TLS `ApplicationData` record content type.
pub const RECORD_APPLICATION_DATA: u8 = 23;

/// TLS handshake type: `ClientHello`.
pub const HS_CLIENT_HELLO: u8 = 1;

/// TLS handshake type: `ServerHello`.
pub const HS_SERVER_HELLO: u8 = 2;

/// TLS handshake type: `Certificate`.
pub const HS_CERTIFICATE: u8 = 11;

/// TLS handshake type: `ServerHelloDone`.
pub const HS_SERVER_HELLO_DONE: u8 = 14;

/// TLS handshake type: `ClientKeyExchange`.
pub const HS_CLIENT_KEY_EXCHANGE: u8 = 16;

/// TLS handshake type: `Finished`.
pub const HS_FINISHED: u8 = 20;

/// `HMAC-SHA1` tag size in bytes.
pub const MAC_LEN: usize = 20;

/// `RC4-128` symmetric key length in bytes.
pub const RC4_KEY_LEN: usize = 16;

/// Maximum plaintext payload bytes allowed per outgoing TLS record (RFC 4346 §6.2.1).
pub const MAX_TLS_FRAGMENT: usize = 16_384;

/// Upper bound accepted for an incoming TLS record ciphertext length.
pub const MAX_TLS_CIPHERTEXT_RECORD: usize = 18_432;

/// Default deadline for completing a client TLS handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub use cert::{
    DEFAULT_CN, DEFAULT_RSA_BITS, DEFAULT_VALIDITY_DAYS, LEAF_SERIAL, OID_RSA_ENCRYPTION, SIG_OIDS,
    ServerIdentity, encoded_otg3_issuer_der, extract_public_key_from_der_cert, patch_signature_oid,
};
pub use crypto::{
    Rc4State, TlsKeyBlock, constant_time_eq, finished_verify_data, prf_tls10, record_mac_sha1,
};
pub use record::TlsRecordWire;
pub use server::{TlsServerConfig, TlsStream, accept_tls11_rc4, connect_tls11_rc4_client};
