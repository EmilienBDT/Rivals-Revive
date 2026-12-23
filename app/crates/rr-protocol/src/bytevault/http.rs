//! `ByteVault` HTTP-over-`TLS` handler sharing the `Blaze` port (`14219`).
//!
//! Serves player profile pictures (`Pictures/<uid>`) as raw `JPEG` bytes fragmented
//! across `<= 16 384`-byte `TLS` records, delegates `Unlocks` requests to
//! [`ByteVaultUnlocksService`], and stores arbitrary client writes in memory.

use std::collections::BTreeMap;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::ProtocolError;
use crate::dlc::{ByteVaultFormat, ByteVaultHttpReply, ByteVaultUnlocksService, DlcInventory};
use crate::tdf::{TdfField, encode_tdf, tdf_tag};
use crate::tls::TlsStream;

/// Maximum accepted HTTP request header size over `TLS`.
pub const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
/// Maximum accepted `ByteVault` HTTP request body size (`16 MiB`).
pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// `ByteVault` category holding player profile pictures.
pub const PICTURES_CATEGORY: &str = "Pictures";
/// Leading magic bytes of a valid `JPEG` image.
pub const JPEG_MAGIC: [u8; 3] = [0xFF, 0xD8, 0xFF];

/// Returns `true` when `bytes` start with an HTTP verb rather than binary `Fire2`.
#[must_use]
pub fn is_http_prefix(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(7)];
    let verb = prefix.split(|&b| b == b' ').next().unwrap_or(&[]);
    matches!(
        verb,
        b"GET" | b"POST" | b"PUT" | b"DELETE" | b"HEAD" | b"PATCH"
    )
}

/// Parsed `HTTP/1.x` request received over `TLS` on the `Blaze`/`ByteVault` port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Uppercase HTTP method (e.g. `"GET"`, `"PUT"`).
    pub method: String,
    /// Raw request target (path and optional query string).
    pub target: String,
    /// Lowercased HTTP header map.
    pub headers: BTreeMap<String, String>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Returns `true` when the client requested `Connection: close`.
    #[must_use]
    pub fn connection_close(&self) -> bool {
        self.headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
    }

    /// Parses the numeric `Content-Length` header if present.
    #[must_use]
    pub fn content_length(&self) -> Option<usize> {
        self.headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<usize>().ok())
    }

    /// Returns headers with credentials and EA tokens redacted for safe logging.
    #[must_use]
    pub fn redact_headers_for_log(&self) -> Vec<(String, String)> {
        self.headers
            .iter()
            .map(|(k, v)| {
                let is_secret = matches!(k.as_str(), "authorization" | "cookie" | "set-cookie")
                    || k.starts_with("x-auth")
                    || (k.contains("token") && k != "x-token-type");
                if is_secret && !v.is_empty() {
                    let preview: String = v.chars().take(6).collect();
                    let char_count = v.chars().count();
                    (
                        k.clone(),
                        format!("{preview}... (redacted, {char_count} chars)"),
                    )
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect()
    }
}

/// Client-uploaded `ByteVault` record persisted in memory for inspection or reuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredByteVaultRecord {
    /// `ByteVault` context name.
    pub context: String,
    /// `ByteVault` category name.
    pub category: String,
    /// Sanitized record name.
    pub record_name: String,
    /// Request `Content-Type` header (or `application/octet-stream`).
    pub content_type: String,
    /// Raw uploaded payload bytes.
    pub body: Vec<u8>,
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.contains("..")
        && !segment.contains('/')
        && !segment.contains('\\')
        && !segment.contains('\0')
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parses `/1.0/contexts/<ctx>/categories/<cat>/records/<name>` and rejects traversal.
#[must_use]
pub fn parse_record_path(target: &str) -> Option<(String, String, String)> {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    let rest = path.strip_prefix("/1.0/contexts/")?;
    let (ctx_raw, after_ctx) = rest.split_once("/categories/")?;
    let (cat_raw, after_cat) = after_ctx.split_once("/records/")?;
    if after_cat.contains('/') {
        return None;
    }
    let ctx = percent_decode(ctx_raw);
    let cat = percent_decode(cat_raw);
    let name = percent_decode(after_cat);
    if !is_safe_segment(&ctx) || !is_safe_segment(&cat) || !is_safe_segment(&name) {
        return None;
    }
    Some((ctx, cat, name))
}

/// In-memory `ByteVault` server state combining profile pictures, client writes,
/// and DLC/Overwatch `Unlocks` records.
#[derive(Debug, Clone, Default)]
pub struct ByteVaultServerState {
    pictures: BTreeMap<i64, Vec<u8>>,
    written_records: BTreeMap<(String, String, String), StoredByteVaultRecord>,
    unlocks: ByteVaultUnlocksService,
    format: ByteVaultFormat,
}

impl ByteVaultServerState {
    /// Creates an empty `ByteVault` server state using `JSON` responses.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty `ByteVault` server state using the chosen wire format.
    #[must_use]
    pub fn with_format(format: ByteVaultFormat) -> Self {
        Self {
            format,
            ..Self::default()
        }
    }

    /// Stores a raw `JPEG` profile picture for `uid` after validating the `JPEG` magic header.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidHandshakeMessage`] if `jpeg_bytes` does not start
    /// with the `JPEG` SOI marker (`FF D8 FF`).
    pub fn set_picture(&mut self, uid: i64, jpeg_bytes: Vec<u8>) -> Result<(), ProtocolError> {
        if !jpeg_bytes.starts_with(&JPEG_MAGIC) {
            return Err(ProtocolError::InvalidHandshakeMessage(
                "ByteVault picture payload is not a valid JPEG",
            ));
        }
        self.pictures.insert(uid, jpeg_bytes);
        Ok(())
    }

    /// Removes the stored profile picture for `uid`.
    pub fn remove_picture(&mut self, uid: i64) {
        self.pictures.remove(&uid);
    }

    /// Returns the raw `JPEG` bytes stored for `uid`, if present.
    #[must_use]
    pub fn picture(&self, uid: i64) -> Option<&[u8]> {
        self.pictures.get(&uid).map(Vec::as_slice)
    }

    /// Returns a client-written record stored under `(context, category, record_name)`.
    #[must_use]
    pub fn written_record(
        &self,
        context: &str,
        category: &str,
        record_name: &str,
    ) -> Option<&StoredByteVaultRecord> {
        self.written_records.get(&(
            context.to_owned(),
            category.to_owned(),
            record_name.to_owned(),
        ))
    }

    /// Returns mutable access to the underlying [`ByteVaultUnlocksService`].
    #[must_use]
    pub fn unlocks_mut(&mut self) -> &mut ByteVaultUnlocksService {
        &mut self.unlocks
    }

    /// Returns a read-only reference to all client-written `ByteVault` records.
    #[must_use]
    pub const fn written_records(
        &self,
    ) -> &BTreeMap<(String, String, String), StoredByteVaultRecord> {
        &self.written_records
    }

    /// Handles a parsed `ByteVault` HTTP request and returns the HTTP reply.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if `Heat` encoding fails.
    pub fn handle_request(
        &mut self,
        req: &HttpRequest,
        inventory: &DlcInventory,
    ) -> Result<ByteVaultHttpReply, ProtocolError> {
        if let Some(reply) = self.unlocks.handle_request(
            &req.method,
            &req.target,
            &req.body,
            inventory,
            self.format,
        )? {
            return Ok(reply);
        }

        if let Some((context, category, record_name)) = parse_record_path(&req.target) {
            match req.method.as_str() {
                "PUT" | "POST" | "PATCH" => {
                    let content_type = req
                        .headers
                        .get("content-type")
                        .cloned()
                        .unwrap_or_else(|| "application/octet-stream".to_owned());
                    self.written_records.insert(
                        (context.clone(), category.clone(), record_name.clone()),
                        StoredByteVaultRecord {
                            context,
                            category,
                            record_name,
                            content_type,
                            body: req.body.clone(),
                        },
                    );
                    return Ok(self.empty_ok_reply());
                }
                "GET" if category == PICTURES_CATEGORY => {
                    if let Ok(uid) = record_name.parse::<i64>()
                        && let Some(jpeg) = self.pictures.get(&uid)
                    {
                        return Ok(ByteVaultHttpReply {
                            status: "200 OK",
                            content_type: "image/jpeg",
                            body: jpeg.clone(),
                        });
                    }
                }
                _ => {}
            }
        }

        let path = req
            .target
            .split_once('?')
            .map_or(req.target.as_str(), |(p, _)| p);
        let is_listing =
            path.contains("/recordinfo") || path.trim_end_matches('/').ends_with("/records");
        if is_listing {
            match self.format {
                ByteVaultFormat::Json => Ok(ByteVaultHttpReply {
                    status: "200 OK",
                    content_type: "application/json",
                    body: br#"{"records":[],"totalCount":0}"#.to_vec(),
                }),
                ByteVaultFormat::Heat => Ok(ByteVaultHttpReply {
                    status: "200 OK",
                    content_type: "application/heat",
                    body: encode_tdf(&[
                        TdfField::empty_list(tdf_tag(b"LIST"), crate::tdf::TdfWireType::Struct),
                        TdfField::int(tdf_tag(b"TOTL"), 0),
                    ])?,
                }),
            }
        } else {
            Ok(self.empty_ok_reply())
        }
    }

    fn empty_ok_reply(&self) -> ByteVaultHttpReply {
        match self.format {
            ByteVaultFormat::Json => ByteVaultHttpReply {
                status: "200 OK",
                content_type: "application/json",
                body: b"{}".to_vec(),
            },
            ByteVaultFormat::Heat => ByteVaultHttpReply {
                status: "200 OK",
                content_type: "application/heat",
                body: Vec::new(),
            },
        }
    }
}

/// Formats a [`ByteVaultHttpReply`] as an `HTTP/1.1` message, preserving keep-alive
/// unless `close` is `true`.
#[must_use]
pub fn format_http_response(reply: &ByteVaultHttpReply, close: bool) -> Vec<u8> {
    let conn = if close { "\r\nConnection: close" } else { "" };
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}{conn}\r\n\r\n",
        reply.status,
        reply.content_type,
        reply.body.len()
    );
    let mut out = Vec::with_capacity(header.len() + reply.body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&reply.body);
    out
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_header_block(head: &[u8]) -> Option<(String, String, BTreeMap<String, String>)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let target = parts.next()?.to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    Some((method, target, headers))
}

async fn read_header_block<S: AsyncRead + Unpin>(
    tls: &mut TlsStream<S>,
    buf: &mut Vec<u8>,
) -> Result<Option<usize>, ProtocolError> {
    loop {
        if let Some(pos) = find_header_end(buf) {
            return Ok(Some(pos));
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Ok(None);
        }
        let Some(chunk) = tls.read_app_data().await? else {
            return Ok(None);
        };
        buf.extend_from_slice(&chunk);
    }
}

async fn read_body_bytes<S: AsyncRead + Unpin>(
    tls: &mut TlsStream<S>,
    buf: &mut Vec<u8>,
    content_length: usize,
) -> Result<Option<Vec<u8>>, ProtocolError> {
    while buf.len() < content_length {
        let Some(chunk) = tls.read_app_data().await? else {
            return Ok(None);
        };
        buf.extend_from_slice(&chunk);
    }
    Ok(Some(buf.drain(..content_length).collect()))
}

/// Serves one or more `ByteVault` `HTTP/1.1` requests over an established [`TlsStream`].
///
/// Outgoing responses pass through [`TlsStream::write_app_data`], ensuring strict
/// `<= 16 384`-byte `TLS` record fragmentation (e.g., for profile picture `JPEG`s).
///
/// # Errors
///
/// Returns [`ProtocolError`] on `TLS` transport or `TDF` encoding errors.
pub async fn serve_bytevault_tls_connection<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut TlsStream<S>,
    initial_bytes: Vec<u8>,
    state: &mut ByteVaultServerState,
    inventory: &DlcInventory,
) -> Result<usize, ProtocolError> {
    let mut buf = initial_bytes;
    let mut served = 0usize;

    loop {
        if buf.is_empty() {
            let Some(chunk) = tls.read_app_data().await? else {
                return Ok(served);
            };
            buf.extend_from_slice(&chunk);
        }

        let Some(head_end) = read_header_block(tls, &mut buf).await? else {
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                let err = ByteVaultHttpReply {
                    status: "400 Bad Request",
                    content_type: "text/plain",
                    body: b"header too large".to_vec(),
                };
                tls.write_app_data(&format_http_response(&err, true))
                    .await?;
            }
            return Ok(served);
        };

        let head: Vec<u8> = buf.drain(..head_end).collect();
        buf.drain(..4); // CRLFCRLF
        let Some((method, target, headers)) = parse_header_block(&head) else {
            let err = ByteVaultHttpReply {
                status: "400 Bad Request",
                content_type: "text/plain",
                body: b"malformed request line".to_vec(),
            };
            tls.write_app_data(&format_http_response(&err, true))
                .await?;
            return Ok(served);
        };

        let content_length = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if content_length > MAX_HTTP_BODY_BYTES {
            let err = ByteVaultHttpReply {
                status: "413 Payload Too Large",
                content_type: "text/plain",
                body: b"payload too large".to_vec(),
            };
            tls.write_app_data(&format_http_response(&err, true))
                .await?;
            return Ok(served);
        }

        let Some(body) = read_body_bytes(tls, &mut buf, content_length).await? else {
            return Ok(served);
        };

        let req = HttpRequest {
            method,
            target,
            headers,
            body,
        };
        let close = req.connection_close();
        let reply = state.handle_request(&req, inventory)?;
        tls.write_app_data(&format_http_response(&reply, close))
            .await?;
        served = served.saturating_add(1);
        if close {
            return Ok(served);
        }
    }
}
