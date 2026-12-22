//! `Fire2` binary framing for Blaze TCP/`TLS` streams.
//!
//! Standard header (12 bytes):
//! `size_lo(u16 BE) | component(u16 BE) | command(u16 BE) | error(u16 BE) | msg_type(u8) | options(u8) | seq(u16 BE)`
//!
//! When bit [`FIRE2_OPT_EXTENDED_SIZE`] (`0x10`) is set in `options`, a 2-byte
//! `size_hi(u16 BE)` follows immediately (14-byte header total), yielding a
//! 32-bit payload length `(size_hi << 16) | size_lo`.

use crate::ProtocolError;

/// Standard `Fire2` frame header length in bytes.
pub const FIRE2_HEADER_LEN: usize = 12;

/// Extended `Fire2` frame header length in bytes (with 16-bit `size_hi`).
pub const FIRE2_EXTENDED_HEADER_LEN: usize = 14;

/// `options` flag bit indicating a 2-byte `size_hi` extension follows the 12-byte header.
pub const FIRE2_OPT_EXTENDED_SIZE: u8 = 0x10;

/// Defensive maximum decoded payload size (16 MiB) preventing OOM on crafted headers.
pub const MAX_FIRE2_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Logical `Fire2` message type encoded in header byte `8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fire2MessageType {
    /// Client/peer RPC request (`0x00`).
    Request,
    /// Successful RPC reply (`0x10`).
    Reply,
    /// Server-to-client asynchronous notification (`0x20`).
    Notification,
    /// Error RPC reply (`0x30`).
    ErrorReply,
    /// Transport keepalive ping (`0x40`).
    Ping,
    /// Transport keepalive ping reply (`0x50`).
    PingReply,
    /// Any other raw wire value preserved verbatim.
    Other(u8),
}

impl Fire2MessageType {
    /// Encodes the message type into header byte `8`.
    #[must_use]
    pub const fn to_wire_byte(self) -> u8 {
        match self {
            Self::Request => 0x00,
            Self::Reply => 0x10,
            Self::Notification => 0x20,
            Self::ErrorReply => 0x30,
            Self::Ping => 0x40,
            Self::PingReply => 0x50,
            Self::Other(b) => b,
        }
    }

    /// Decodes header byte `8` into a [`Fire2MessageType`].
    #[must_use]
    pub const fn from_wire_byte(byte: u8) -> Self {
        match byte {
            0x00 => Self::Request,
            0x10 => Self::Reply,
            0x20 => Self::Notification,
            0x30 => Self::ErrorReply,
            0x40 => Self::Ping,
            0x50 => Self::PingReply,
            other => Self::Other(other),
        }
    }
}

/// Decoded or outbound `Fire2` protocol frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fire2Frame {
    /// Blaze component identifier.
    pub component: u16,
    /// Component command or notification identifier.
    pub command: u16,
    /// Error code (`0` on success).
    pub error: u16,
    /// Wire message type (byte `8`).
    pub msg_type: Fire2MessageType,
    /// Frame option flags (byte `9`; [`FIRE2_OPT_EXTENDED_SIZE`] is managed automatically on encode).
    pub options: u8,
    /// Sequence / message identifier echoed in replies.
    pub seq: u16,
    /// Raw `TDF` payload bytes.
    pub payload: Vec<u8>,
}

impl Fire2Frame {
    /// Builds a request frame (`msg_type = 0x00`).
    #[must_use]
    pub const fn request(component: u16, command: u16, seq: u16, payload: Vec<u8>) -> Self {
        Self {
            component,
            command,
            error: 0,
            msg_type: Fire2MessageType::Request,
            options: 0,
            seq,
            payload,
        }
    }

    /// Builds a reply frame (`msg_type = 0x10`).
    #[must_use]
    pub const fn reply(component: u16, command: u16, seq: u16, payload: Vec<u8>) -> Self {
        Self {
            component,
            command,
            error: 0,
            msg_type: Fire2MessageType::Reply,
            options: 0,
            seq,
            payload,
        }
    }

    /// Builds an error reply frame (`msg_type = 0x30`).
    #[must_use]
    pub const fn error_reply(
        component: u16,
        command: u16,
        error: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            component,
            command,
            error,
            msg_type: Fire2MessageType::ErrorReply,
            options: 0,
            seq,
            payload,
        }
    }

    /// Builds an asynchronous notification frame (`msg_type = 0x20`).
    #[must_use]
    pub const fn notification(component: u16, command: u16, seq: u16, payload: Vec<u8>) -> Self {
        Self {
            component,
            command,
            error: 0,
            msg_type: Fire2MessageType::Notification,
            options: 0,
            seq,
            payload,
        }
    }

    /// Builds a transport keepalive ping frame (`msg_type = 0x40`).
    #[must_use]
    pub const fn ping(seq: u16) -> Self {
        Self {
            component: 0,
            command: 0,
            error: 0,
            msg_type: Fire2MessageType::Ping,
            options: 0,
            seq,
            payload: Vec::new(),
        }
    }

    /// Builds a transport keepalive ping reply frame (`msg_type = 0x50`).
    #[must_use]
    pub const fn ping_reply(seq: u16) -> Self {
        Self {
            component: 0,
            command: 0,
            error: 0,
            msg_type: Fire2MessageType::PingReply,
            options: 0,
            seq,
            payload: Vec::new(),
        }
    }

    /// Encodes the frame using a 12-byte header (or 14-byte extended header if `payload.len() > 65_535`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Fire2Frame`] if `payload.len()` exceeds 32-bit bounds.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let len_u32 = u32::try_from(self.payload.len()).map_err(|_| {
            ProtocolError::Fire2Frame(format!(
                "payload length {} exceeds 32-bit Fire2 limit",
                self.payload.len()
            ))
        })?;
        let size_lo = u16::try_from(len_u32 & 0xFFFF).unwrap_or(0);
        let size_hi = u16::try_from(len_u32 >> 16).unwrap_or(0);
        let extended = size_hi > 0;
        let options = if extended {
            self.options | FIRE2_OPT_EXTENDED_SIZE
        } else {
            self.options & !FIRE2_OPT_EXTENDED_SIZE
        };
        let header_len = if extended {
            FIRE2_EXTENDED_HEADER_LEN
        } else {
            FIRE2_HEADER_LEN
        };

        let mut out = Vec::with_capacity(header_len + self.payload.len());
        out.extend_from_slice(&size_lo.to_be_bytes());
        out.extend_from_slice(&self.component.to_be_bytes());
        out.extend_from_slice(&self.command.to_be_bytes());
        out.extend_from_slice(&self.error.to_be_bytes());
        out.push(self.msg_type.to_wire_byte());
        out.push(options);
        out.extend_from_slice(&self.seq.to_be_bytes());
        if extended {
            out.extend_from_slice(&size_hi.to_be_bytes());
        }
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Attempts to decode one complete frame from the start of a streaming buffer.
    ///
    /// Returns `Ok(None)` when more bytes are required, `Ok(Some((frame, consumed)))`
    /// when a full frame was decoded, or `Err` if the declared payload exceeds
    /// [`MAX_FIRE2_PAYLOAD_LEN`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Fire2Frame`] if the declared length exceeds safety limits.
    pub fn try_decode_prefix(buf: &[u8]) -> Result<Option<(Self, usize)>, ProtocolError> {
        if buf.len() < FIRE2_HEADER_LEN {
            return Ok(None);
        }

        let size_lo = u32::from(u16::from_be_bytes([buf[0], buf[1]]));
        let component = u16::from_be_bytes([buf[2], buf[3]]);
        let command = u16::from_be_bytes([buf[4], buf[5]]);
        let error = u16::from_be_bytes([buf[6], buf[7]]);
        let msg_type = Fire2MessageType::from_wire_byte(buf[8]);
        let options = buf[9];
        let seq = u16::from_be_bytes([buf[10], buf[11]]);

        let (header_len, payload_len_u32) = if (options & FIRE2_OPT_EXTENDED_SIZE) != 0 {
            if buf.len() < FIRE2_EXTENDED_HEADER_LEN {
                return Ok(None);
            }
            let size_hi = u32::from(u16::from_be_bytes([buf[12], buf[13]]));
            (FIRE2_EXTENDED_HEADER_LEN, (size_hi << 16) | size_lo)
        } else {
            (FIRE2_HEADER_LEN, size_lo)
        };

        let payload_len = usize::try_from(payload_len_u32).map_err(|_| {
            ProtocolError::Fire2Frame("Fire2 payload length overflows usize".to_owned())
        })?;
        if payload_len > MAX_FIRE2_PAYLOAD_LEN {
            return Err(ProtocolError::Fire2Frame(format!(
                "Fire2 payload length {payload_len} exceeds safety limit {MAX_FIRE2_PAYLOAD_LEN}"
            )));
        }

        let total = header_len.checked_add(payload_len).ok_or_else(|| {
            ProtocolError::Fire2Frame("Fire2 total frame length overflow".to_owned())
        })?;
        if buf.len() < total {
            return Ok(None);
        }

        let payload = buf[header_len..total].to_vec();
        Ok(Some((
            Self {
                component,
                command,
                error,
                msg_type,
                options,
                seq,
                payload,
            },
            total,
        )))
    }

    /// Decodes a single `Fire2` frame from `buf`, returning an error if incomplete.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Fire2Frame`] if `buf` is truncated or exceeds safety bounds.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        let Some((frame, _)) = Self::try_decode_prefix(buf)? else {
            return Err(ProtocolError::Fire2Frame(
                "truncated Fire2 frame".to_owned(),
            ));
        };
        Ok(frame)
    }

    /// Decodes a single `Fire2` frame, rejecting trailing bytes after the frame.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Fire2Frame`] on truncation, oversize header, or trailing bytes.
    pub fn decode_exact(buf: &[u8]) -> Result<Self, ProtocolError> {
        let Some((frame, consumed)) = Self::try_decode_prefix(buf)? else {
            return Err(ProtocolError::Fire2Frame(
                "truncated Fire2 frame".to_owned(),
            ));
        };
        if consumed != buf.len() {
            return Err(ProtocolError::Fire2Frame(format!(
                "unexpected {} trailing bytes after Fire2 frame",
                buf.len() - consumed
            )));
        }
        Ok(frame)
    }
}
