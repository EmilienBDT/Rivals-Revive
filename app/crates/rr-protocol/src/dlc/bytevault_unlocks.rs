//! `ByteVault` `Unlocks` HTTP-over-`TLS` endpoints for `nfs-rivals-pc` and
//! `nfs-rivals-common`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::catalog::DlcInventory;
use crate::ProtocolError;
use crate::tdf::{TdfField, encode_tdf, tdf_tag};

/// Maximum accepted payload size for a single `ByteVault` `Unlocks` record write.
pub const MAX_UNLOCK_RECORD_BYTES: usize = 64 * 1024;

/// Wire serialization format for `ByteVault` `recordinfo` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ByteVaultFormat {
    /// Standard REST `JSON` (`application/json`).
    #[default]
    Json,
    /// Binary `TDF` `Heat2` (`application/heat`).
    Heat,
}

/// Metadata + payload representation of a `ByteVault` `Unlocks` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteVaultUnlockRecord {
    /// `ByteVault` context (`"nfs-rivals-pc"` or `"nfs-rivals-common"`).
    pub context: String,
    /// Category name (`"Unlocks"`).
    pub category: String,
    /// Record name / key.
    #[serde(rename = "recordName")]
    pub record_name: String,
    /// Owner ID (`NUCLEUS_PERSONA` or `NUCLEUS_USER`).
    #[serde(rename = "ownerId")]
    pub owner_id: i64,
    /// Owner type string.
    #[serde(rename = "ownerType")]
    pub owner_type: String,
    /// Raw record body bytes (omitted from `recordinfo` `JSON` listing).
    #[serde(skip_serializing, default)]
    pub payload: Vec<u8>,
}

/// Query parameters for `GET .../categories/Unlocks/recordinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteVaultUnlocksQuery {
    /// Context (`"nfs-rivals-pc"` or `"nfs-rivals-common"`).
    pub context: String,
    /// Requested owner ID.
    pub owner_id: i64,
    /// Requested owner type.
    pub owner_type: String,
    /// Optional record name filter (`recordName`).
    pub record_name_filter: Option<String>,
    /// Pagination start offset (`offset`).
    pub offset: usize,
    /// Pagination page size (`maxresultcount`).
    pub max_result_count: usize,
}

/// Parsed `ByteVault` `Unlocks` HTTP route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteVaultUnlocksRoute {
    /// Listing query (`.../recordinfo` or `.../records`).
    RecordInfo(ByteVaultUnlocksQuery),
    /// Single record read (`GET .../records/<name>`).
    GetRecord {
        /// `ByteVault` context.
        context: String,
        /// Sanitized record name.
        record_name: String,
        /// Owner ID query parameter.
        owner_id: i64,
        /// Owner type query parameter.
        owner_type: String,
    },
    /// Single record write (`PUT`/`POST .../records/<name>`).
    PutRecord {
        /// `ByteVault` context.
        context: String,
        /// Sanitized record name.
        record_name: String,
        /// Owner ID query parameter.
        owner_id: i64,
        /// Owner type query parameter.
        owner_type: String,
    },
}

/// HTTP reply produced by [`ByteVaultUnlocksService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteVaultHttpReply {
    /// HTTP status line text (e.g. `"200 OK"`).
    pub status: &'static str,
    /// MIME content type header value.
    pub content_type: &'static str,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl ByteVaultHttpReply {
    /// Serializes the reply as an `HTTP/1.1` message ready for `TLS` transmission.
    #[must_use]
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let header = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        let mut out = Vec::with_capacity(header.len() + self.body.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

#[derive(Debug, Serialize)]
struct RecordInfoJson<'a> {
    records: &'a [ByteVaultUnlockRecord],
    #[serde(rename = "totalCount")]
    total_count: usize,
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

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_record_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k).to_ascii_lowercase(), percent_decode(v));
    }
    map
}

/// Parses an HTTP method and path/query targeting `ByteVault` `Unlocks` endpoints.
///
/// Rejects path traversal attempts and unknown contexts.
#[must_use]
pub fn parse_unlocks_route(method: &str, path_and_query: &str) -> Option<ByteVaultUnlocksRoute> {
    let (path, query_raw) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let rest = path.strip_prefix("/1.0/contexts/")?;
    let (ctx, after_ctx) = rest.split_once("/categories/Unlocks/")?;
    if ctx != "nfs-rivals-pc" && ctx != "nfs-rivals-common" {
        return None;
    }

    let params = parse_query_params(query_raw);
    let owner_id = params
        .get("ownerid")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let owner_type = params
        .get("ownertype")
        .cloned()
        .unwrap_or_else(|| "NUCLEUS_PERSONA".to_owned());

    let trimmed = after_ctx.trim_end_matches('/');
    if trimmed == "recordinfo" || trimmed == "records" {
        let record_name_filter = params.get("recordname").filter(|s| !s.is_empty()).cloned();
        let offset = params
            .get("offset")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let max_result_count = params
            .get("maxresultcount")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(100);
        return Some(ByteVaultUnlocksRoute::RecordInfo(ByteVaultUnlocksQuery {
            context: ctx.to_owned(),
            owner_id,
            owner_type,
            record_name_filter,
            offset,
            max_result_count,
        }));
    }

    let raw_name = trimmed.strip_prefix("records/")?;
    let record_name = percent_decode(raw_name);
    if !is_safe_record_name(&record_name) {
        return None;
    }

    match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" => Some(ByteVaultUnlocksRoute::GetRecord {
            context: ctx.to_owned(),
            record_name,
            owner_id,
            owner_type,
        }),
        "PUT" | "POST" => Some(ByteVaultUnlocksRoute::PutRecord {
            context: ctx.to_owned(),
            record_name,
            owner_id,
            owner_type,
        }),
        _ => None,
    }
}

/// In-memory `ByteVault` `Unlocks` store combining DLC/Overwatch unlock records
/// with game-written records.
#[derive(Debug, Clone, Default)]
pub struct ByteVaultUnlocksService {
    stored: BTreeMap<(String, i64, String), Vec<u8>>,
}

impl ByteVaultUnlocksService {
    /// Creates an empty `ByteVault` `Unlocks` service.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes all unlock records visible to `query` for a player's [`DlcInventory`].
    #[must_use]
    pub fn records_for_inventory(
        &self,
        query: &ByteVaultUnlocksQuery,
        inventory: &DlcInventory,
    ) -> Vec<ByteVaultUnlockRecord> {
        let mut by_name: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for name in inventory.bytevault_unlock_records() {
            let payload = format!(r#"{{"unlocked":true,"recordName":"{name}"}}"#).into_bytes();
            by_name.insert(name.to_owned(), payload);
        }

        for ((ctx, owner_id, rec_name), body) in &self.stored {
            if ctx == &query.context && *owner_id == query.owner_id {
                by_name.insert(rec_name.clone(), body.clone());
            }
        }

        by_name
            .into_iter()
            .filter(|(name, _)| {
                query
                    .record_name_filter
                    .as_deref()
                    .is_none_or(|filter| name.contains(filter))
            })
            .map(|(record_name, payload)| ByteVaultUnlockRecord {
                context: query.context.clone(),
                category: "Unlocks".to_owned(),
                record_name,
                owner_id: query.owner_id,
                owner_type: query.owner_type.clone(),
                payload,
            })
            .collect()
    }

    fn handle_record_info(
        &self,
        query: &ByteVaultUnlocksQuery,
        inventory: &DlcInventory,
        format: ByteVaultFormat,
    ) -> Result<ByteVaultHttpReply, ProtocolError> {
        let all = self.records_for_inventory(query, inventory);
        let total_count = all.len();
        let page: Vec<ByteVaultUnlockRecord> = all
            .into_iter()
            .skip(query.offset)
            .take(query.max_result_count)
            .collect();

        match format {
            ByteVaultFormat::Json => {
                let doc = RecordInfoJson {
                    records: &page,
                    total_count,
                };
                let encoded = serde_json::to_vec(&doc)
                    .unwrap_or_else(|_| br#"{"records":[],"totalCount":0}"#.to_vec());
                Ok(ByteVaultHttpReply {
                    status: "200 OK",
                    content_type: "application/json",
                    body: encoded,
                })
            }
            ByteVaultFormat::Heat => {
                let rows = page
                    .iter()
                    .map(|r| {
                        vec![
                            TdfField::string(tdf_tag(b"NAME"), &r.record_name),
                            TdfField::int(tdf_tag(b"OWNR"), r.owner_id),
                        ]
                    })
                    .collect();
                let encoded = encode_tdf(&[
                    TdfField::list_struct(tdf_tag(b"LIST"), rows),
                    TdfField::int(
                        tdf_tag(b"TOTL"),
                        i64::try_from(total_count).unwrap_or(i64::MAX),
                    ),
                ])?;
                Ok(ByteVaultHttpReply {
                    status: "200 OK",
                    content_type: "application/heat",
                    body: encoded,
                })
            }
        }
    }

    /// Handles a `ByteVault` `Unlocks` HTTP request, returning `Ok(None)` if the route
    /// does not belong to `Unlocks`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::TdfEncode`] if `Heat` encoding fails.
    pub fn handle_request(
        &mut self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
        inventory: &DlcInventory,
        format: ByteVaultFormat,
    ) -> Result<Option<ByteVaultHttpReply>, ProtocolError> {
        let Some(route) = parse_unlocks_route(method, path_and_query) else {
            return Ok(None);
        };

        match route {
            ByteVaultUnlocksRoute::RecordInfo(query) => {
                Ok(Some(self.handle_record_info(&query, inventory, format)?))
            }
            ByteVaultUnlocksRoute::GetRecord {
                context,
                record_name,
                owner_id,
                owner_type,
            } => {
                let query = ByteVaultUnlocksQuery {
                    context,
                    owner_id,
                    owner_type,
                    record_name_filter: Some(record_name.clone()),
                    offset: 0,
                    max_result_count: 100,
                };
                let match_rec = self
                    .records_for_inventory(&query, inventory)
                    .into_iter()
                    .find(|r| r.record_name == record_name);
                if let Some(record) = match_rec {
                    Ok(Some(ByteVaultHttpReply {
                        status: "200 OK",
                        content_type: "application/json",
                        body: record.payload,
                    }))
                } else {
                    Ok(Some(ByteVaultHttpReply {
                        status: "404 Not Found",
                        content_type: "application/json",
                        body: br#"{"error":"not_found"}"#.to_vec(),
                    }))
                }
            }
            ByteVaultUnlocksRoute::PutRecord {
                context,
                record_name,
                owner_id,
                ..
            } => {
                if body.len() > MAX_UNLOCK_RECORD_BYTES {
                    return Ok(Some(ByteVaultHttpReply {
                        status: "400 Bad Request",
                        content_type: "application/json",
                        body: br#"{"error":"payload_too_large"}"#.to_vec(),
                    }));
                }
                self.stored
                    .insert((context, owner_id, record_name), body.to_vec());
                Ok(Some(ByteVaultHttpReply {
                    status: "200 OK",
                    content_type: "application/json",
                    body: br#"{"status":"ok"}"#.to_vec(),
                }))
            }
        }
    }
}
