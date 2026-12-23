//! Multiplexing wire headers and streaming helpers shared between the client
//! loopback bridge (`127.0.0.1`) and the host `iroh` demultiplexer.

use iroh::endpoint::{RecvStream, SendStream};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::error::NetworkError;

/// Protocol version byte placed at the start of every multiplexed `QUIC` stream.
pub const MUX_STREAM_VERSION: u8 = 1;
/// Exact byte length of a serialized [`StreamHeader`].
pub const STREAM_HEADER_LEN: usize = 4;
/// Maximum payload bytes accepted in a framed `QoS` UDP relay message.
pub const MAX_QOS_DGRAM_BYTES: usize = 4096;
/// Maximum payload bytes accepted in a framed control-plane RPC message.
pub const MAX_CONTROL_RPC_BYTES: usize = rr_api_types::MAX_CONTROL_RPC_BYTES;

/// Magic byte identifying Rivals Revive gameplay `QUIC` datagrams.
pub const DGRAM_MAGIC: u8 = 0x52; // 'R'
/// Version byte for [`GameplayDatagram`] frames.
pub const DGRAM_VERSION: u8 = 1;
/// Byte length of the [`GameplayDatagram`] framing header.
pub const GAMEPLAY_DGRAM_HEADER_LEN: usize = 6;
/// Logical peer slot reserved for the host machine.
pub const HOST_SLOT: u16 = 0;
/// Logical destination slot requesting broadcast to all other peers and the host.
pub const BROADCAST_SLOT: u16 = 0xFFFF;

/// Logical tunnel channel carried by a reliable bidirectional `QUIC` stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TunnelChannel {
    /// EA Redirector `TCP` (`42127`).
    RedirectorTcp = 1,
    /// `Blaze` / `ByteVault` `TCP` (`14219`).
    BlazeTcp = 2,
    /// `DirtySDK` `QoS` HTTP `TCP` (`17502`).
    QosHttpTcp = 3,
    /// `DirtySDK` `QoS` UDP primary probe (`17502`).
    QosUdpPrimary = 4,
    /// `DirtySDK` `QoS` UDP secondary probe (`17503`).
    QosUdpSecondary = 5,
    /// Lightweight control-plane latency ping echo stream.
    ControlPing = 6,
    /// Authenticated client <-> host control-plane RPC stream.
    ControlRpc = 7,
}

impl TunnelChannel {
    /// Returns the wire discriminant byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a wire discriminant byte into a [`TunnelChannel`].
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::Stream`] if the byte is unknown.
    pub fn try_from_u8(byte: u8) -> Result<Self, NetworkError> {
        match byte {
            1 => Ok(Self::RedirectorTcp),
            2 => Ok(Self::BlazeTcp),
            3 => Ok(Self::QosHttpTcp),
            4 => Ok(Self::QosUdpPrimary),
            5 => Ok(Self::QosUdpSecondary),
            6 => Ok(Self::ControlPing),
            7 => Ok(Self::ControlRpc),
            other => Err(NetworkError::Stream(format!(
                "unknown tunnel channel id {other}"
            ))),
        }
    }
}

/// Fixed `4`-byte header written at the start of every multiplexed `QUIC` bi-stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamHeader {
    /// Target logical service channel.
    pub channel: TunnelChannel,
    /// Originating local loopback port (diagnostic / UDP correlation metadata).
    pub src_port: u16,
}

impl StreamHeader {
    /// Encodes the header into `[version, channel, src_port_hi, src_port_lo]`.
    #[must_use]
    pub const fn encode(self) -> [u8; STREAM_HEADER_LEN] {
        let port = self.src_port.to_be_bytes();
        [MUX_STREAM_VERSION, self.channel.as_u8(), port[0], port[1]]
    }

    /// Decodes a `4`-byte stream header, validating version and channel tag.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::Stream`] if the version or channel ID is invalid.
    pub fn decode(bytes: [u8; STREAM_HEADER_LEN]) -> Result<Self, NetworkError> {
        if bytes[0] != MUX_STREAM_VERSION {
            return Err(NetworkError::Stream(format!(
                "unsupported mux stream version {}",
                bytes[0]
            )));
        }
        let channel = TunnelChannel::try_from_u8(bytes[1])?;
        let src_port = u16::from_be_bytes([bytes[2], bytes[3]]);
        Ok(Self { channel, src_port })
    }
}

/// Writes a [`StreamHeader`] to a `QUIC` [`SendStream`].
///
/// # Errors
///
/// Returns [`NetworkError::Stream`] on write failure.
pub async fn write_stream_header(
    send: &mut SendStream,
    header: StreamHeader,
) -> Result<(), NetworkError> {
    send.write_all(&header.encode())
        .await
        .map_err(|err| NetworkError::Stream(format!("failed to write stream header: {err}")))
}

/// Reads a [`StreamHeader`] from a `QUIC` [`RecvStream`].
///
/// # Errors
///
/// Returns [`NetworkError::Stream`] on EOF, read failure, or invalid header bytes.
pub async fn read_stream_header(recv: &mut RecvStream) -> Result<StreamHeader, NetworkError> {
    let mut buf = [0u8; STREAM_HEADER_LEN];
    recv.read_exact(&mut buf)
        .await
        .map_err(|err| NetworkError::Stream(format!("failed to read stream header: {err}")))?;
    StreamHeader::decode(buf)
}

/// Writes one length-prefixed (`u16` BE) `QoS` UDP payload onto a reliable `QUIC` stream.
///
/// # Errors
///
/// Returns [`NetworkError::DatagramTooLarge`] if `payload` exceeds [`MAX_QOS_DGRAM_BYTES`],
/// or [`NetworkError::Stream`] on I/O failure.
pub async fn write_framed_datagram(
    send: &mut SendStream,
    payload: &[u8],
) -> Result<(), NetworkError> {
    if payload.len() > MAX_QOS_DGRAM_BYTES {
        return Err(NetworkError::DatagramTooLarge {
            len: payload.len(),
            max: MAX_QOS_DGRAM_BYTES,
        });
    }
    let len = u16::try_from(payload.len())
        .map_err(|_| NetworkError::Stream("QoS datagram length overflow".to_owned()))?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|err| NetworkError::Stream(format!("failed to write QoS length: {err}")))?;
    send.write_all(payload)
        .await
        .map_err(|err| NetworkError::Stream(format!("failed to write QoS payload: {err}")))?;
    Ok(())
}

/// Reads one length-prefixed (`u16` BE) `QoS` UDP payload from a reliable `QUIC` stream.
/// Returns `Ok(None)` on clean EOF before the length prefix.
///
/// # Errors
///
/// Returns [`NetworkError::DatagramTooLarge`] or [`NetworkError::Stream`] on malformed input.
pub async fn read_framed_datagram(recv: &mut RecvStream) -> Result<Option<Vec<u8>>, NetworkError> {
    let mut len_buf = [0u8; 2];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(err) => {
            return Err(NetworkError::Stream(format!(
                "failed to read QoS length: {err}"
            )));
        }
    }
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len > MAX_QOS_DGRAM_BYTES {
        return Err(NetworkError::DatagramTooLarge {
            len,
            max: MAX_QOS_DGRAM_BYTES,
        });
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .map_err(|err| NetworkError::Stream(format!("failed to read QoS payload: {err}")))?;
    Ok(Some(payload))
}

/// Writes one length-prefixed (`u32` BE) control RPC payload onto a reliable `QUIC` stream.
///
/// # Errors
///
/// Returns [`NetworkError::DatagramTooLarge`] if `payload` exceeds [`MAX_CONTROL_RPC_BYTES`],
/// or [`NetworkError::Stream`] on I/O failure.
pub async fn write_framed_message(
    send: &mut SendStream,
    payload: &[u8],
) -> Result<(), NetworkError> {
    if payload.len() > MAX_CONTROL_RPC_BYTES {
        return Err(NetworkError::DatagramTooLarge {
            len: payload.len(),
            max: MAX_CONTROL_RPC_BYTES,
        });
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| NetworkError::Stream("control RPC length overflow".to_owned()))?;
    send.write_all(&len.to_be_bytes()).await.map_err(|err| {
        NetworkError::Stream(format!("failed to write control RPC length: {err}"))
    })?;
    send.write_all(payload).await.map_err(|err| {
        NetworkError::Stream(format!("failed to write control RPC payload: {err}"))
    })?;
    Ok(())
}

/// Reads one length-prefixed (`u32` BE) control RPC payload from a reliable `QUIC` stream.
/// Returns `Ok(None)` on clean EOF before the length prefix.
///
/// # Errors
///
/// Returns [`NetworkError::DatagramTooLarge`] or [`NetworkError::Stream`] on malformed input.
pub async fn read_framed_message(recv: &mut RecvStream) -> Result<Option<Vec<u8>>, NetworkError> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(err) => {
            return Err(NetworkError::Stream(format!(
                "failed to read control RPC length: {err}"
            )));
        }
    }
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| NetworkError::Stream("control RPC length exceeds usize".to_owned()))?;
    if len > MAX_CONTROL_RPC_BYTES {
        return Err(NetworkError::DatagramTooLarge {
            len,
            max: MAX_CONTROL_RPC_BYTES,
        });
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.map_err(|err| {
        NetworkError::Stream(format!("failed to read control RPC payload: {err}"))
    })?;
    Ok(Some(payload))
}

/// Framed gameplay `UDP` (`3659`) packet sent via unreliable `iroh` `QUIC` datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameplayDatagram {
    /// Logical source slot (`0` = host, `1..` = connected clients).
    pub src_slot: u16,
    /// Logical destination slot (`0` = host, `0xFFFF` = broadcast).
    pub dst_slot: u16,
    /// Raw `DirtySDK` `UDP 3659` payload bytes.
    pub payload: Vec<u8>,
}

impl GameplayDatagram {
    /// Serializes the datagram with its `6`-byte header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GAMEPLAY_DGRAM_HEADER_LEN + self.payload.len());
        out.push(DGRAM_MAGIC);
        out.push(DGRAM_VERSION);
        out.extend_from_slice(&self.src_slot.to_be_bytes());
        out.extend_from_slice(&self.dst_slot.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decodes a raw `QUIC` datagram into a [`GameplayDatagram`].
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::Datagram`] if truncated or carrying an invalid magic/version.
    pub fn decode(raw: &[u8]) -> Result<Self, NetworkError> {
        if raw.len() < GAMEPLAY_DGRAM_HEADER_LEN {
            return Err(NetworkError::Datagram(
                "gameplay datagram shorter than header".to_owned(),
            ));
        }
        if raw[0] != DGRAM_MAGIC {
            return Err(NetworkError::Datagram(format!(
                "invalid gameplay datagram magic 0x{:02x}",
                raw[0]
            )));
        }
        if raw[1] != DGRAM_VERSION {
            return Err(NetworkError::Datagram(format!(
                "unsupported gameplay datagram version {}",
                raw[1]
            )));
        }
        let src_slot = u16::from_be_bytes([raw[2], raw[3]]);
        let dst_slot = u16::from_be_bytes([raw[4], raw[5]]);
        Ok(Self {
            src_slot,
            dst_slot,
            payload: raw[GAMEPLAY_DGRAM_HEADER_LEN..].to_vec(),
        })
    }
}

/// Pumps bytes bidirectionally between a local `TCP` socket and an `iroh` `QUIC` stream.
///
/// # Errors
///
/// Returns [`NetworkError::Stream`] only if an unexpected fatal error occurs; normal
/// EOF and peer resets finish cleanly.
pub async fn pump_tcp_and_quic(
    tcp: TcpStream,
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<(), NetworkError> {
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();

    let up = async {
        let res = tokio::io::copy(&mut tcp_rx, &mut send).await;
        let _ = send.finish();
        res
    };
    let down = async {
        let res = tokio::io::copy(&mut recv, &mut tcp_tx).await;
        let _ = tcp_tx.shutdown().await;
        res
    };

    let (up_res, down_res) = tokio::join!(up, down);
    if let Err(err) = up_res {
        tracing::debug!(error = %err, "TCP -> QUIC relay ended");
    }
    if let Err(err) = down_res {
        tracing::debug!(error = %err, "QUIC -> TCP relay ended");
    }
    Ok(())
}
