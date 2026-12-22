//! Async `TLS 1.1` `RC4` server acceptor (and matching synthetic client helper for tests).

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};

use super::cert::{ServerIdentity, extract_public_key_from_der_cert};
use super::crypto::{TlsKeyBlock, constant_time_eq, finished_verify_data};
use super::record::{TlsRecordWire, hs_message};
use super::{
    CIPHER_TLS_RSA_WITH_RC4_128_SHA, DEFAULT_HANDSHAKE_TIMEOUT, HS_CERTIFICATE, HS_CLIENT_HELLO,
    HS_CLIENT_KEY_EXCHANGE, HS_FINISHED, HS_SERVER_HELLO, HS_SERVER_HELLO_DONE, RECORD_ALERT,
    RECORD_APPLICATION_DATA, RECORD_CHANGE_CIPHER_SPEC, RECORD_HANDSHAKE, VER_TLS11,
};
use crate::ProtocolError;

/// Configuration for [`accept_tls11_rc4`].
#[derive(Debug, Clone)]
pub struct TlsServerConfig {
    /// Maximum duration allowed for the peer to complete the TLS handshake.
    pub handshake_timeout: Duration,
}

impl Default for TlsServerConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

/// Active encrypted `TLS 1.1` `RC4` stream ready for Blaze `Fire2` or `ByteVault` HTTP traffic.
pub struct TlsStream<S> {
    wire: TlsRecordWire<S>,
}

impl<S> fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("wire", &self.wire)
            .finish()
    }
}

impl<S: AsyncRead + Unpin> TlsStream<S> {
    /// Reads the next decrypted `ApplicationData` payload.
    ///
    /// Ignores repeated handshake records and returns `Ok(None)` on `close_notify`
    /// alert (`level=1, desc=0`) or clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::PeerAlert`] on fatal/non-close alerts,
    /// [`ProtocolError::UnexpectedRecordType`] on invalid record types, or MAC/IO errors.
    pub async fn read_app_data(&mut self) -> Result<Option<Vec<u8>>, ProtocolError> {
        loop {
            match self.wire.recv_record().await {
                Ok((RECORD_HANDSHAKE, _, _)) => {}
                Ok((RECORD_APPLICATION_DATA, _, body)) => return Ok(Some(body)),
                Ok((RECORD_ALERT, _, body)) => {
                    let level = body.first().copied().unwrap_or(0);
                    let description = body.get(1).copied().unwrap_or(0);
                    if level == 1 && description == 0 {
                        return Ok(None);
                    }
                    return Err(ProtocolError::PeerAlert { level, description });
                }
                Ok((actual, _, _)) => {
                    return Err(ProtocolError::UnexpectedRecordType {
                        expected: RECORD_APPLICATION_DATA,
                        actual,
                    });
                }
                Err(ProtocolError::ConnectionClosed) => return Ok(None),
                Err(err) => return Err(err),
            }
        }
    }

    /// Reads a single decrypted TLS record directly (useful for fragmentation verification).
    ///
    /// # Errors
    ///
    /// Returns any decoding, MAC verification, or transport error.
    pub async fn recv_record(&mut self) -> Result<(u8, u16, Vec<u8>), ProtocolError> {
        self.wire.recv_record().await
    }
}

impl<S: AsyncWrite + Unpin> TlsStream<S> {
    /// Encrypts and sends `data` across as many `<= 16_384`-byte TLS records as required.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Io`] or [`ProtocolError::RecordTooLarge`] on failure.
    pub async fn write_app_data(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        self.wire.send_record(RECORD_APPLICATION_DATA, data).await
    }
}

impl<S> TlsStream<S> {
    /// Unwraps the underlying [`TlsRecordWire`].
    #[must_use]
    pub fn into_inner(self) -> TlsRecordWire<S> {
        self.wire
    }
}

fn parse_client_hello(msg: &[u8]) -> Result<([u8; 32], Vec<u16>), ProtocolError> {
    let body = msg.get(4..).ok_or(ProtocolError::InvalidHandshakeMessage(
        "truncated ClientHello",
    ))?;
    let rand_slice = body
        .get(2..34)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "missing ClientHello random",
        ))?;
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(rand_slice);

    let &sid_len = body.get(34).ok_or(ProtocolError::InvalidHandshakeMessage(
        "missing ClientHello session id length",
    ))?;
    let cs_pos =
        35usize
            .checked_add(usize::from(sid_len))
            .ok_or(ProtocolError::InvalidHandshakeMessage(
                "session id overflow",
            ))?;
    let cs_len_bytes =
        body.get(cs_pos..cs_pos + 2)
            .ok_or(ProtocolError::InvalidHandshakeMessage(
                "missing ClientHello cipher suites length",
            ))?;
    let cs_len = usize::from(u16::from_be_bytes([cs_len_bytes[0], cs_len_bytes[1]]));
    if cs_len % 2 != 0 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "odd cipher suites byte length",
        ));
    }
    let suites_bytes =
        body.get(cs_pos + 2..cs_pos + 2 + cs_len)
            .ok_or(ProtocolError::InvalidHandshakeMessage(
                "truncated ClientHello cipher suites",
            ))?;
    let suites = suites_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_be_bytes(pair))
        .collect();
    Ok((client_random, suites))
}

fn build_server_hello() -> Result<([u8; 32], Vec<u8>), ProtocolError> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
    let mut server_random = [0u8; 32];
    server_random[..4].copy_from_slice(&now_secs.to_be_bytes());
    getrandom::fill(&mut server_random[4..])
        .map_err(|err| ProtocolError::CertGeneration(format!("RNG error: {err}")))?;

    let mut body = Vec::with_capacity(38);
    body.extend_from_slice(&VER_TLS11.to_be_bytes());
    body.extend_from_slice(&server_random);
    body.push(0x00); // empty session_id
    body.extend_from_slice(&CIPHER_TLS_RSA_WITH_RC4_128_SHA.to_be_bytes());
    body.push(0x00); // null compression
    Ok((server_random, hs_message(HS_SERVER_HELLO, &body)?))
}

fn build_certificate_msg(cert_der: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let cert_len = u32::try_from(cert_der.len())
        .map_err(|_| ProtocolError::RecordTooLarge {
            len: cert_der.len(),
            max: 0x00FF_FFFF,
        })?
        .to_be_bytes();
    let entry_len = cert_der.len() + 3;
    let list_len = u32::try_from(entry_len)
        .map_err(|_| ProtocolError::RecordTooLarge {
            len: entry_len,
            max: 0x00FF_FFFF,
        })?
        .to_be_bytes();

    let mut body = Vec::with_capacity(3 + entry_len);
    body.extend_from_slice(&list_len[1..4]);
    body.extend_from_slice(&cert_len[1..4]);
    body.extend_from_slice(cert_der);
    hs_message(HS_CERTIFICATE, &body)
}

fn check_handshake_record(rtype: u8, msg: &[u8], expected_htype: u8) -> Result<(), ProtocolError> {
    if rtype == RECORD_ALERT {
        let level = msg.first().copied().unwrap_or(0);
        let description = msg.get(1).copied().unwrap_or(0);
        return Err(ProtocolError::PeerAlert { level, description });
    }
    if rtype != RECORD_HANDSHAKE {
        return Err(ProtocolError::UnexpectedRecordType {
            expected: RECORD_HANDSHAKE,
            actual: rtype,
        });
    }
    let actual = msg
        .first()
        .copied()
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "empty handshake message",
        ))?;
    if actual != expected_htype {
        return Err(ProtocolError::UnexpectedHandshakeType {
            expected: expected_htype,
            actual,
        });
    }
    Ok(())
}

/// Performs a `TLS 1.1` `TLS_RSA_WITH_RC4_128_SHA` server handshake with strict timeout.
///
/// Outgoing records always carry version `0x0302` (`TLS 1.1`), never echoing `0x0300`
/// from `NFS14.exe`'s `ClientHello`.
///
/// # Errors
///
/// Returns [`ProtocolError::HandshakeTimeout`] if the deadline expires, or any
/// protocol/cryptographic/transport error encountered during negotiation.
pub async fn accept_tls11_rc4<S>(
    stream: S,
    identity: &ServerIdentity,
    config: &TlsServerConfig,
) -> Result<TlsStream<S>, ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(
        config.handshake_timeout,
        accept_tls11_rc4_inner(stream, identity),
    )
    .await
    .map_err(|_| ProtocolError::HandshakeTimeout(config.handshake_timeout))?
}

async fn accept_tls11_rc4_inner<S>(
    stream: S,
    identity: &ServerIdentity,
) -> Result<TlsStream<S>, ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = TlsRecordWire::new(stream);
    let mut transcript = Vec::with_capacity(2048);

    // 1. ClientHello (never echo incoming 0x0300 record version).
    let (rtype, _client_ver, ch) = wire.recv_record().await?;
    check_handshake_record(rtype, &ch, HS_CLIENT_HELLO)?;
    let (client_random, suites) = parse_client_hello(&ch)?;
    if !suites.contains(&CIPHER_TLS_RSA_WITH_RC4_128_SHA) {
        return Err(ProtocolError::UnsupportedCipherSuite);
    }
    transcript.extend_from_slice(&ch);

    // 2-4. ServerHello + Certificate + ServerHelloDone as separate 0x0302 records.
    let (server_random, sh) = build_server_hello()?;
    let cert_msg = build_certificate_msg(identity.cert_der())?;
    let shd = hs_message(HS_SERVER_HELLO_DONE, &[])?;
    for msg in [&sh, &cert_msg, &shd] {
        transcript.extend_from_slice(msg);
        wire.send_record(RECORD_HANDSHAKE, msg).await?;
    }

    // 5. ClientKeyExchange.
    let (rtype, _ver, cke) = wire.recv_record().await?;
    check_handshake_record(rtype, &cke, HS_CLIENT_KEY_EXCHANGE)?;
    transcript.extend_from_slice(&cke);
    let cke_body = cke.get(4..).ok_or(ProtocolError::InvalidHandshakeMessage(
        "truncated ClientKeyExchange",
    ))?;
    let encrypted = if cke_body.len() > identity.rsa_modulus_bytes() {
        let len_prefix = cke_body
            .get(..2)
            .ok_or(ProtocolError::InvalidHandshakeMessage(
                "missing ClientKeyExchange length",
            ))?;
        let enc_len = usize::from(u16::from_be_bytes([len_prefix[0], len_prefix[1]]));
        cke_body
            .get(2..2 + enc_len)
            .ok_or(ProtocolError::InvalidHandshakeMessage(
                "truncated RSA encrypted premaster",
            ))?
    } else {
        cke_body
    };
    let pre_master = identity.decrypt_premaster_pkcs1(encrypted)?;
    let keys = TlsKeyBlock::derive(&pre_master, &client_random, &server_random);

    // 6. Client ChangeCipherSpec.
    let (rtype, _ver, ccs) = wire.recv_record().await?;
    if rtype == RECORD_ALERT {
        let level = ccs.first().copied().unwrap_or(0);
        let description = ccs.get(1).copied().unwrap_or(0);
        return Err(ProtocolError::PeerAlert { level, description });
    }
    if rtype != RECORD_CHANGE_CIPHER_SPEC {
        return Err(ProtocolError::UnexpectedRecordType {
            expected: RECORD_CHANGE_CIPHER_SPEC,
            actual: rtype,
        });
    }
    wire.activate_read(&keys.client_key, keys.client_mac);

    // 7. Client Finished (encrypted).
    let (rtype, _ver, cfin) = wire.recv_record().await?;
    check_handshake_record(rtype, &cfin, HS_FINISHED)?;
    let got_verify = cfin
        .get(4..16)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "truncated client Finished",
        ))?;
    let expected_client_verify =
        finished_verify_data(&keys.master_secret, b"client finished", &transcript);
    if !constant_time_eq(got_verify, &expected_client_verify) {
        return Err(ProtocolError::InvalidFinishedVerifyData);
    }
    transcript.extend_from_slice(&cfin);

    // 8. Server ChangeCipherSpec + Finished (encrypted).
    wire.send_record(RECORD_CHANGE_CIPHER_SPEC, &[0x01]).await?;
    wire.activate_write(&keys.server_key, keys.server_mac);
    let server_verify = finished_verify_data(&keys.master_secret, b"server finished", &transcript);
    let sfin = hs_message(HS_FINISHED, &server_verify)?;
    wire.send_record(RECORD_HANDSHAKE, &sfin).await?;

    Ok(TlsStream { wire })
}

async fn client_recv_server_flight<S>(
    wire: &mut TlsRecordWire<S>,
    transcript: &mut Vec<u8>,
) -> Result<([u8; 32], Vec<u8>), ProtocolError>
where
    S: AsyncRead + Unpin,
{
    let (rtype, ver, sh) = wire.recv_record().await?;
    check_handshake_record(rtype, &sh, HS_SERVER_HELLO)?;
    if ver != VER_TLS11 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "ServerHello record version was not TLS 1.1 (0x0302)",
        ));
    }
    let sr_slice = sh.get(6..38).ok_or(ProtocolError::InvalidHandshakeMessage(
        "truncated ServerHello random",
    ))?;
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(sr_slice);
    transcript.extend_from_slice(&sh);

    let (rtype, ver, cert_msg) = wire.recv_record().await?;
    check_handshake_record(rtype, &cert_msg, HS_CERTIFICATE)?;
    if ver != VER_TLS11 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "Certificate record version was not TLS 1.1 (0x0302)",
        ));
    }
    let leaf_der = cert_msg
        .get(10..)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "truncated Certificate payload",
        ))?
        .to_vec();
    transcript.extend_from_slice(&cert_msg);

    let (rtype, ver, done_msg) = wire.recv_record().await?;
    check_handshake_record(rtype, &done_msg, HS_SERVER_HELLO_DONE)?;
    if ver != VER_TLS11 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "ServerHelloDone record version was not TLS 1.1 (0x0302)",
        ));
    }
    transcript.extend_from_slice(&done_msg);

    Ok((server_random, leaf_der))
}

/// Synthetic `ProtoSSL`-compatible `TLS 1.1` `RC4` client for loopback/E2E tests.
///
/// Sends `ClientHello` using `client_hello_record_version` (e.g. `0x0300` like `NFS14.exe`),
/// verifies the server answers with `0x0302`, extracts the server RSA public key directly
/// from the leaf `DER` certificate, and returns `(TlsStream, server_cert_der)`.
///
/// # Errors
///
/// Returns any handshake, verification, RSA encryption, or transport error.
pub async fn connect_tls11_rc4_client<S>(
    stream: S,
    client_hello_record_version: u16,
) -> Result<(TlsStream<S>, Vec<u8>), ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = TlsRecordWire::new_with_record_version(stream, client_hello_record_version);
    let mut transcript = Vec::with_capacity(2048);

    let mut client_random = [0u8; 32];
    getrandom::fill(&mut client_random)
        .map_err(|err| ProtocolError::CertGeneration(format!("RNG error: {err}")))?;

    let mut ch_body = Vec::with_capacity(42);
    ch_body.extend_from_slice(&VER_TLS11.to_be_bytes());
    ch_body.extend_from_slice(&client_random);
    ch_body.push(0x00); // empty session_id
    ch_body.extend_from_slice(&2u16.to_be_bytes());
    ch_body.extend_from_slice(&CIPHER_TLS_RSA_WITH_RC4_128_SHA.to_be_bytes());
    ch_body.extend_from_slice(&[0x01, 0x00]); // null compression
    let ch = hs_message(HS_CLIENT_HELLO, &ch_body)?;
    transcript.extend_from_slice(&ch);
    wire.send_record(RECORD_HANDSHAKE, &ch).await?;

    // Expect ServerHello, Certificate, ServerHelloDone — all at record version 0x0302.
    let (server_random, leaf_der) = client_recv_server_flight(&mut wire, &mut transcript).await?;

    // Switch outgoing records to TLS 1.1 (0x0302) after ClientHello, matching NFS14.exe.
    wire.set_record_version(VER_TLS11);

    let pub_key = extract_public_key_from_der_cert(&leaf_der)?;
    let mut pre_master = zeroize::Zeroizing::new([0u8; 48]);
    pre_master[..2].copy_from_slice(&VER_TLS11.to_be_bytes());
    getrandom::fill(&mut pre_master[2..])
        .map_err(|err| ProtocolError::CertGeneration(format!("RNG error: {err}")))?;
    let encrypted = pub_key
        .pkcs1v15_encrypt(&*pre_master)
        .map_err(|err| ProtocolError::CertGeneration(format!("RSA encrypt failed: {err}")))?;
    let enc_len = u16::try_from(encrypted.len()).map_err(|_| ProtocolError::RecordTooLarge {
        len: encrypted.len(),
        max: usize::from(u16::MAX),
    })?;
    let mut cke_body = Vec::with_capacity(2 + encrypted.len());
    cke_body.extend_from_slice(&enc_len.to_be_bytes());
    cke_body.extend_from_slice(&encrypted);
    let cke = hs_message(HS_CLIENT_KEY_EXCHANGE, &cke_body)?;
    transcript.extend_from_slice(&cke);
    wire.send_record(RECORD_HANDSHAKE, &cke).await?;

    let keys = TlsKeyBlock::derive(&*pre_master, &client_random, &server_random);
    wire.send_record(RECORD_CHANGE_CIPHER_SPEC, &[0x01]).await?;
    wire.activate_write(&keys.client_key, keys.client_mac);

    let client_verify = finished_verify_data(&keys.master_secret, b"client finished", &transcript);
    let cfin = hs_message(HS_FINISHED, &client_verify)?;
    transcript.extend_from_slice(&cfin);
    wire.send_record(RECORD_HANDSHAKE, &cfin).await?;

    let (ccs_type, ccs_ver, _ccs) = wire.recv_record().await?;
    if ccs_type != RECORD_CHANGE_CIPHER_SPEC {
        return Err(ProtocolError::UnexpectedRecordType {
            expected: RECORD_CHANGE_CIPHER_SPEC,
            actual: ccs_type,
        });
    }
    if ccs_ver != VER_TLS11 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "server ChangeCipherSpec version was not TLS 1.1 (0x0302)",
        ));
    }
    wire.activate_read(&keys.server_key, keys.server_mac);

    let (sfin_type, sfin_ver, sfin) = wire.recv_record().await?;
    check_handshake_record(sfin_type, &sfin, HS_FINISHED)?;
    if sfin_ver != VER_TLS11 {
        return Err(ProtocolError::InvalidHandshakeMessage(
            "server Finished version was not TLS 1.1 (0x0302)",
        ));
    }
    let got_server_verify = sfin
        .get(4..16)
        .ok_or(ProtocolError::InvalidHandshakeMessage(
            "truncated server Finished",
        ))?;
    let expected_server_verify =
        finished_verify_data(&keys.master_secret, b"server finished", &transcript);
    if !constant_time_eq(got_server_verify, &expected_server_verify) {
        return Err(ProtocolError::InvalidFinishedVerifyData);
    }

    Ok((TlsStream { wire }, leaf_der))
}
