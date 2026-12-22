//! Error types exposed by `rr-protocol`.

use std::time::Duration;

/// Errors returned by TLS framing/handshakes, certificate generation, and protocol codecs.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// Underlying async or filesystem I/O failure.
    #[error("protocol I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Failure originating from `rr-core` (e.g., applying restrictive ACLs).
    #[error("core error: {0}")]
    Core(#[from] rr_core::CoreError),
    /// Pure-Rust certificate or RSA identity generation failed.
    #[error("certificate generation error: {0}")]
    CertGeneration(String),
    /// Loading or validating a stored private key or certificate failed.
    #[error("failed to load TLS key or certificate: {0}")]
    KeyLoad(String),
    /// The peer did not complete the TLS handshake before the deadline.
    #[error("TLS handshake timed out after {0:?}")]
    HandshakeTimeout(Duration),
    /// Received an unexpected TLS record content type.
    #[error("unexpected TLS record type: expected {expected}, got {actual}")]
    UnexpectedRecordType {
        /// Expected content type byte.
        expected: u8,
        /// Actual content type byte received.
        actual: u8,
    },
    /// Received an unexpected TLS handshake message type.
    #[error("unexpected TLS handshake type: expected {expected}, got {actual}")]
    UnexpectedHandshakeType {
        /// Expected handshake message type byte.
        expected: u8,
        /// Actual handshake message type byte received.
        actual: u8,
    },
    /// Client did not offer `TLS_RSA_WITH_RC4_128_SHA` (`0x0005`).
    #[error("client did not offer supported cipher suite TLS_RSA_WITH_RC4_128_SHA (0x0005)")]
    UnsupportedCipherSuite,
    /// A handshake message was truncated or structurally invalid.
    #[error("invalid TLS handshake message: {0}")]
    InvalidHandshakeMessage(&'static str),
    /// RSA `PKCS#1` v1.5 decryption of the premaster secret failed.
    #[error("RSA PKCS#1 v1.5 decryption failed")]
    RsaDecryptFailed,
    /// Peer `Finished` `verify_data` did not match the handshake transcript.
    #[error("TLS Finished verify_data mismatch")]
    InvalidFinishedVerifyData,
    /// Incoming record `HMAC-SHA1` verification failed.
    #[error("bad TLS record MAC at sequence {seq}")]
    BadRecordMac {
        /// Sequence number of the rejected record.
        seq: u64,
    },
    /// Encrypted record was shorter than the 20-byte `HMAC-SHA1` trailer.
    #[error("encrypted TLS record shorter than HMAC-SHA1 tag")]
    RecordTooShort,
    /// TLS record exceeded maximum permitted length.
    #[error("TLS record too large ({len} bytes, max {max})")]
    RecordTooLarge {
        /// Observed byte length.
        len: usize,
        /// Maximum allowed byte length.
        max: usize,
    },
    /// Peer sent a non-close TLS alert record.
    #[error("received TLS alert (level={level}, description={description})")]
    PeerAlert {
        /// Alert level (`1` = warning, `2` = fatal).
        level: u8,
        /// Alert description code.
        description: u8,
    },
    /// Peer closed the transport stream cleanly or mid-record.
    #[error("TLS connection closed")]
    ConnectionClosed,
    /// A `TDF` tag string violated length or ASCII character bounds.
    #[error("invalid TDF tag: {0}")]
    InvalidTdfTag(String),
    /// Decoding a `TDF` (`Heat2`) payload failed (truncated, malformed, or limit exceeded).
    #[error("TDF decode error: {0}")]
    TdfDecode(String),
    /// Encoding a `TDF` (`Heat2`) payload failed (type mismatch or out-of-range value).
    #[error("TDF encode error: {0}")]
    TdfEncode(String),
    /// Decoding or encoding a `Fire2` frame header failed.
    #[error("Fire2 frame error: {0}")]
    Fire2Frame(String),
}
