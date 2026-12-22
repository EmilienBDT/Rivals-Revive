//! `ByteVault` HTTP-over-`TLS` server sharing the `Blaze` TCP port (`14219`).

pub mod http;

pub use http::{
    ByteVaultServerState, HttpRequest, JPEG_MAGIC, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES,
    PICTURES_CATEGORY, StoredByteVaultRecord, format_http_response, is_http_prefix,
    parse_record_path, serve_bytevault_tls_connection,
};
