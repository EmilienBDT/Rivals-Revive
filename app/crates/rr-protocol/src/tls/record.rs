//! Async `TLS 1.1` record layer with strict `<= 16 384`-byte outgoing fragmentation
//! and constant-time `HMAC-SHA1` verification.

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::crypto::{Rc4State, constant_time_eq, record_mac_sha1};
use super::{MAC_LEN, MAX_TLS_CIPHERTEXT_RECORD, MAX_TLS_FRAGMENT, RC4_KEY_LEN, VER_TLS11};
use crate::ProtocolError;

#[derive(Zeroize, ZeroizeOnDrop)]
struct CipherState {
    rc4: Rc4State,
    mac_key: [u8; MAC_LEN],
    seq: u64,
}

/// Framed async `TLS` record stream supporting directional `RC4-128` + `HMAC-SHA1`.
pub struct TlsRecordWire<S> {
    stream: S,
    record_version: u16,
    rx: Option<CipherState>,
    tx: Option<CipherState>,
}

impl<S> fmt::Debug for TlsRecordWire<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsRecordWire")
            .field(
                "record_version",
                &format_args!("0x{:04x}", self.record_version),
            )
            .field("rx_active", &self.rx.is_some())
            .field("tx_active", &self.tx.is_some())
            .field("rx_seq", &self.rx.as_ref().map(|c| c.seq))
            .field("tx_seq", &self.tx.as_ref().map(|c| c.seq))
            .finish_non_exhaustive()
    }
}

impl<S> TlsRecordWire<S> {
    /// Wraps `stream` using `TLS 1.1` (`0x0302`) for all outgoing records.
    #[must_use]
    pub fn new(stream: S) -> Self {
        Self::new_with_record_version(stream, VER_TLS11)
    }

    /// Wraps `stream` with an explicit outgoing record version (e.g. `0x0300` for test `ClientHello`).
    #[must_use]
    pub fn new_with_record_version(stream: S, version: u16) -> Self {
        Self {
            stream,
            record_version: version,
            rx: None,
            tx: None,
        }
    }

    /// Returns the outgoing record layer version currently configured.
    #[must_use]
    pub fn record_version(&self) -> u16 {
        self.record_version
    }

    /// Updates the outgoing record layer version.
    pub fn set_record_version(&mut self, version: u16) {
        self.record_version = version;
    }

    /// Enables inbound `RC4-128` decryption and `HMAC-SHA1` verification starting at sequence `0`.
    pub fn activate_read(&mut self, key: &[u8; RC4_KEY_LEN], mac_key: [u8; MAC_LEN]) {
        self.rx = Some(CipherState {
            rc4: Rc4State::new(key),
            mac_key,
            seq: 0,
        });
    }

    /// Enables outbound `RC4-128` encryption and `HMAC-SHA1` signing starting at sequence `0`.
    pub fn activate_write(&mut self, key: &[u8; RC4_KEY_LEN], mac_key: [u8; MAC_LEN]) {
        self.tx = Some(CipherState {
            rc4: Rc4State::new(key),
            mac_key,
            seq: 0,
        });
    }

    /// Consumes the record layer and returns the underlying transport stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + Unpin> TlsRecordWire<S> {
    /// Reads and optionally decrypts/verifies the next TLS record `(content_type, version, body)`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ConnectionClosed`] on EOF, [`ProtocolError::RecordTooLarge`]
    /// if the record exceeds bounds, [`ProtocolError::RecordTooShort`] or
    /// [`ProtocolError::BadRecordMac`] on integrity failures, or [`ProtocolError::Io`].
    pub async fn recv_record(&mut self) -> Result<(u8, u16, Vec<u8>), ProtocolError> {
        let mut head = [0u8; 5];
        match self.stream.read_exact(&mut head).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(ProtocolError::ConnectionClosed);
            }
            Err(err) => return Err(ProtocolError::Io(err)),
        }

        let rtype = head[0];
        let version = u16::from_be_bytes([head[1], head[2]]);
        let rlen = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if rlen > MAX_TLS_CIPHERTEXT_RECORD {
            return Err(ProtocolError::RecordTooLarge {
                len: rlen,
                max: MAX_TLS_CIPHERTEXT_RECORD,
            });
        }

        let mut frag = vec![0u8; rlen];
        match self.stream.read_exact(&mut frag).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(ProtocolError::ConnectionClosed);
            }
            Err(err) => return Err(ProtocolError::Io(err)),
        }

        if let Some(rx) = self.rx.as_mut() {
            rx.rc4.apply_keystream(&mut frag);
            if frag.len() < MAC_LEN {
                return Err(ProtocolError::RecordTooShort);
            }
            let body_len = frag.len() - MAC_LEN;
            let (body, mac) = frag.split_at(body_len);
            let expected = record_mac_sha1(&rx.mac_key, rx.seq, rtype, version, body);
            if !constant_time_eq(mac, &expected) {
                return Err(ProtocolError::BadRecordMac { seq: rx.seq });
            }
            rx.seq = rx.seq.wrapping_add(1);
            frag.truncate(body_len);
        }

        Ok((rtype, version, frag))
    }
}

impl<S: AsyncWrite + Unpin> TlsRecordWire<S> {
    /// Sends `body` split into one or more TLS records, each carrying at most
    /// [`MAX_TLS_FRAGMENT`] (`16_384`) bytes of plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Io`] or [`ProtocolError::RecordTooLarge`] if framing fails.
    pub async fn send_record(&mut self, rtype: u8, body: &[u8]) -> Result<(), ProtocolError> {
        let ver = self.record_version;
        let mut out = Vec::with_capacity(body.len() + 64);

        if body.is_empty() {
            append_record_fragment(&mut out, rtype, ver, &[], self.tx.as_mut())?;
        } else {
            for chunk in body.chunks(MAX_TLS_FRAGMENT) {
                append_record_fragment(&mut out, rtype, ver, chunk, self.tx.as_mut())?;
            }
        }

        self.stream.write_all(&out).await?;
        self.stream.flush().await?;
        Ok(())
    }
}

fn append_record_fragment(
    out: &mut Vec<u8>,
    rtype: u8,
    ver: u16,
    plain: &[u8],
    tx: Option<&mut CipherState>,
) -> Result<(), ProtocolError> {
    let mut payload = if let Some(state) = tx {
        let mac = record_mac_sha1(&state.mac_key, state.seq, rtype, ver, plain);
        let mut buf = Vec::with_capacity(plain.len() + MAC_LEN);
        buf.extend_from_slice(plain);
        buf.extend_from_slice(&mac);
        state.rc4.apply_keystream(&mut buf);
        state.seq = state.seq.wrapping_add(1);
        buf
    } else {
        plain.to_vec()
    };

    let frag_len = u16::try_from(payload.len()).map_err(|_| ProtocolError::RecordTooLarge {
        len: payload.len(),
        max: usize::from(u16::MAX),
    })?;
    out.push(rtype);
    out.extend_from_slice(&ver.to_be_bytes());
    out.extend_from_slice(&frag_len.to_be_bytes());
    out.append(&mut payload);
    Ok(())
}

/// Frames a TLS handshake message (`msg_type(1) || length(3 BE) || body`).
///
/// # Errors
///
/// Returns [`ProtocolError::RecordTooLarge`] if `body.len()` exceeds 24-bit bounds.
pub fn hs_message(htype: u8, body: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    const MAX_HS_BODY: usize = 0x00FF_FFFF;
    if body.len() > MAX_HS_BODY {
        return Err(ProtocolError::RecordTooLarge {
            len: body.len(),
            max: MAX_HS_BODY,
        });
    }
    let len_be = u32::try_from(body.len())
        .map_err(|_| ProtocolError::RecordTooLarge {
            len: body.len(),
            max: MAX_HS_BODY,
        })?
        .to_be_bytes();
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(htype);
    out.extend_from_slice(&len_be[1..4]);
    out.extend_from_slice(body);
    Ok(out)
}
