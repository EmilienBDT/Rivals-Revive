//! Pure-Rust HTTP routing, centralized error mapping, protocol version checks,
//! and security response headers for the `/api/v1` directory API.

use std::fmt;

use rr_api_types::{ApiError, ApiErrorCode, PROTOCOL_VERSION, ValidationError};
use serde::Serialize;
use serde::de::DeserializeOwned;
use worker::{Headers, Request, Response};

/// Optional request header declaring the caller's wire protocol version.
pub const PROTOCOL_VERSION_HEADER: &str = "x-rivals-protocol-version";
/// Hard upper bound for accepted JSON request bodies (`16 KiB`).
pub const MAX_JSON_BODY_BYTES: usize = 16 * 1024;
/// Maximum allowed length for a `{id}` server identifier path segment.
pub const MAX_SERVER_ID_LEN: usize = 64;

/// Security headers attached to every HTTP response emitted by the Worker.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    (
        "content-security-policy",
        "default-src 'none'; frame-ancestors 'none'",
    ),
    (
        "strict-transport-security",
        "max-age=63072000; includeSubDomains; preload",
    ),
];

/// Centralized Worker error mapped cleanly to HTTP status codes and [`ApiError`] JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerError {
    /// Request path/header/body failed validation (`400`).
    BadRequest(String),
    /// Missing or invalid host authentication token (`401`).
    Unauthorized(String),
    /// Private server password did not match (`403`).
    InvalidPassword(String),
    /// Caller EA account is banned from the server (`403`).
    Banned(String),
    /// Route or server entry was not found (`404`).
    NotFound(String),
    /// Known route called with an unsupported HTTP method (`405`).
    MethodNotAllowed(String),
    /// Active server already holds the requested name (`409`).
    Conflict(String),
    /// Server reached maximum player capacity (`409`).
    ServerFull(String),
    /// Request body exceeds [`MAX_JSON_BODY_BYTES`] (`413`).
    PayloadTooLarge(String),
    /// Caller declared an unsupported protocol version (`426`).
    ProtocolMismatch {
        /// Version compiled into this Worker.
        expected: u32,
        /// Version provided by the caller.
        got: u32,
    },
    /// Rate limit exceeded (`429`).
    RateLimited {
        /// Safe client-facing message.
        message: String,
        /// Suggested retry backoff in seconds.
        retry_after_secs: u64,
    },
    /// Route recognized by the router but not yet implemented (`501`).
    NotImplemented(String),
    /// Unexpected internal error (`500`); raw details are never leaked to clients.
    Internal(String),
}

impl WorkerError {
    /// Returns the HTTP status code associated with this error.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::InvalidPassword(_) | Self::Banned(_) => 403,
            Self::NotFound(_) => 404,
            Self::MethodNotAllowed(_) => 405,
            Self::Conflict(_) | Self::ServerFull(_) => 409,
            Self::PayloadTooLarge(_) => 413,
            Self::ProtocolMismatch { .. } => 426,
            Self::RateLimited { .. } => 429,
            Self::NotImplemented(_) => 501,
            Self::Internal(_) => 500,
        }
    }

    /// Returns the optional `Retry-After` delay in seconds for rate-limited errors.
    #[must_use]
    pub const fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
            _ => None,
        }
    }

    /// Converts this error into the shared client-safe [`ApiError`] JSON contract.
    #[must_use]
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::BadRequest(msg) | Self::MethodNotAllowed(msg) | Self::PayloadTooLarge(msg) => {
                ApiError::new(ApiErrorCode::InvalidRequest, msg.clone())
            }
            Self::Unauthorized(msg) => ApiError::new(ApiErrorCode::Unauthorized, msg.clone()),
            Self::InvalidPassword(msg) => ApiError::new(ApiErrorCode::InvalidPassword, msg.clone()),
            Self::Banned(msg) => ApiError::new(ApiErrorCode::Banned, msg.clone()),
            Self::NotFound(msg) => ApiError::new(ApiErrorCode::ServerNotFound, msg.clone()),
            Self::Conflict(msg) => ApiError::new(ApiErrorCode::ServerNameTaken, msg.clone()),
            Self::ServerFull(msg) => ApiError::new(ApiErrorCode::ServerFull, msg.clone()),
            Self::ProtocolMismatch { expected, got } => ApiError::new(
                ApiErrorCode::ProtocolMismatch,
                format!("unsupported protocol version {got} (expected {expected})"),
            ),
            Self::RateLimited {
                message,
                retry_after_secs,
            } => ApiError::rate_limited(message.clone(), *retry_after_secs),
            Self::NotImplemented(msg) => ApiError::new(ApiErrorCode::InternalError, msg.clone()),
            Self::Internal(_) => {
                ApiError::new(ApiErrorCode::InternalError, "internal server error")
            }
        }
    }
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let api = self.to_api_error();
        write!(f, "HTTP {}: {}", self.status_code(), api.message)
    }
}

impl std::error::Error for WorkerError {}

impl From<ValidationError> for WorkerError {
    fn from(err: ValidationError) -> Self {
        match err {
            ValidationError::UnsupportedProtocolVersion { expected, got } => {
                Self::ProtocolMismatch { expected, got }
            }
            other => Self::BadRequest(other.to_string()),
        }
    }
}

/// Logical API endpoint matched by [`match_route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTarget {
    /// `GET /api/v1/health`.
    Health,
    /// `GET /api/v1/servers/public`.
    ListPublicServers,
    /// `POST /api/v1/servers`.
    RegisterServer,
    /// `POST /api/v1/servers/private/join`.
    JoinPrivateServer,
    /// `POST /api/v1/servers/{id}/heartbeat`.
    Heartbeat {
        /// Validated server identifier extracted from the path.
        server_id: String,
    },
    /// `DELETE /api/v1/servers/{id}`.
    DeregisterServer {
        /// Validated server identifier extracted from the path.
        server_id: String,
    },
    /// `POST /api/v1/official/heartbeat`.
    OfficialHeartbeat,
    /// `DELETE /api/v1/official/servers/{id}`.
    OfficialDeregister {
        /// Validated official server identifier extracted from the path.
        server_id: String,
    },
}

/// Validates the optional `x-rivals-protocol-version` header against [`PROTOCOL_VERSION`].
///
/// # Errors
///
/// Returns [`WorkerError::BadRequest`] if the header is present but not a valid unsigned
/// integer, or [`WorkerError::ProtocolMismatch`] if it differs from [`PROTOCOL_VERSION`].
pub fn validate_protocol_header(raw: Option<&str>) -> Result<(), WorkerError> {
    let Some(value) = raw else {
        return Ok(());
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(WorkerError::BadRequest(format!(
            "empty {PROTOCOL_VERSION_HEADER} header"
        )));
    }
    let parsed: u32 = trimmed.parse().map_err(|_| {
        WorkerError::BadRequest(format!(
            "invalid {PROTOCOL_VERSION_HEADER} header value: expected unsigned integer"
        ))
    })?;
    if parsed != PROTOCOL_VERSION {
        return Err(WorkerError::ProtocolMismatch {
            expected: PROTOCOL_VERSION,
            got: parsed,
        });
    }
    Ok(())
}

/// Matches an HTTP method and path against the versioned `/api/v1/...` directory routes.
///
/// # Errors
///
/// Returns [`WorkerError::MethodNotAllowed`] (`405`) for known paths invoked with an
/// unsupported HTTP method, [`WorkerError::BadRequest`] (`400`) for malformed `{id}`
/// segments, or [`WorkerError::NotFound`] (`404`) for unknown routes.
pub fn match_route(method: &str, path: &str) -> Result<RouteTarget, WorkerError> {
    let normalized_path = normalize_path(path);
    let upper_method = method.trim().to_ascii_uppercase();

    match normalized_path {
        "/api/v1/health" => {
            if upper_method == "GET" {
                Ok(RouteTarget::Health)
            } else {
                Err(method_not_allowed(&upper_method, normalized_path))
            }
        }
        "/api/v1/servers/public" => {
            if upper_method == "GET" {
                Ok(RouteTarget::ListPublicServers)
            } else {
                Err(method_not_allowed(&upper_method, normalized_path))
            }
        }
        "/api/v1/servers/private/join" => {
            if upper_method == "POST" {
                Ok(RouteTarget::JoinPrivateServer)
            } else {
                Err(method_not_allowed(&upper_method, normalized_path))
            }
        }
        "/api/v1/servers" => {
            if upper_method == "POST" {
                Ok(RouteTarget::RegisterServer)
            } else {
                Err(method_not_allowed(&upper_method, normalized_path))
            }
        }
        "/api/v1/official/heartbeat" => {
            if upper_method == "POST" {
                Ok(RouteTarget::OfficialHeartbeat)
            } else {
                Err(method_not_allowed(&upper_method, normalized_path))
            }
        }
        other => match_dynamic_server_route(&upper_method, other),
    }
}

fn match_dynamic_server_route(method: &str, path: &str) -> Result<RouteTarget, WorkerError> {
    if let Some(rest) = path.strip_prefix("/api/v1/official/servers/") {
        if rest.contains('/') {
            return Err(WorkerError::NotFound(format!("route not found: {path}")));
        }
        if method != "DELETE" {
            return Err(method_not_allowed(method, path));
        }
        let server_id = validate_server_id(rest)?;
        return Ok(RouteTarget::OfficialDeregister { server_id });
    }

    let Some(rest) = path.strip_prefix("/api/v1/servers/") else {
        return Err(WorkerError::NotFound(format!("route not found: {path}")));
    };

    let segments: Vec<&str> = rest.split('/').collect();
    match segments.as_slice() {
        [raw_id, "heartbeat"] => {
            if method != "POST" {
                return Err(method_not_allowed(method, path));
            }
            let server_id = validate_server_id(raw_id)?;
            Ok(RouteTarget::Heartbeat { server_id })
        }
        [raw_id] => {
            if method != "DELETE" {
                return Err(method_not_allowed(method, path));
            }
            let server_id = validate_server_id(raw_id)?;
            Ok(RouteTarget::DeregisterServer { server_id })
        }
        _ => Err(WorkerError::NotFound(format!("route not found: {path}"))),
    }
}

fn normalize_path(path: &str) -> &str {
    if path.len() > 1 {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    }
}

fn validate_server_id(raw: &str) -> Result<String, WorkerError> {
    if raw.is_empty() || raw.len() > MAX_SERVER_ID_LEN {
        return Err(WorkerError::BadRequest(format!(
            "server id length must be between 1 and {MAX_SERVER_ID_LEN} characters"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(WorkerError::BadRequest(
            "server id must contain only ASCII alphanumeric characters, '-' or '_'".to_owned(),
        ));
    }
    Ok(raw.to_owned())
}

fn method_not_allowed(method: &str, path: &str) -> WorkerError {
    WorkerError::MethodNotAllowed(format!("method {method} not allowed for {path}"))
}

/// Applies the standard security headers (and optional `Retry-After`) to a `worker::Response`.
///
/// # Errors
///
/// Returns a `worker::Error` if constructing or setting response headers fails.
pub fn apply_security_headers(
    resp: Response,
    retry_after_secs: Option<u64>,
) -> worker::Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", "application/json; charset=utf-8")?;
    for &(name, value) in SECURITY_HEADERS {
        headers.set(name, value)?;
    }
    if let Some(secs) = retry_after_secs {
        headers.set("retry-after", &secs.to_string())?;
    }
    Ok(resp.with_headers(headers))
}

/// Serializes `body` as JSON with the given HTTP `status` and all [`SECURITY_HEADERS`].
///
/// # Errors
///
/// Returns a `worker::Error` if JSON serialization or header creation fails.
pub fn json_response<T: Serialize>(status: u16, body: &T) -> worker::Result<Response> {
    let payload = serde_json::to_string(body)
        .map_err(|err| worker::Error::RustError(format!("json encode failed: {err}")))?;
    let resp = Response::ok(payload)?.with_status(status);
    apply_security_headers(resp, None)
}

/// Renders a [`WorkerError`] as a client-safe JSON [`ApiError`] with security headers.
///
/// # Errors
///
/// Returns a `worker::Error` if JSON serialization or header creation fails.
pub fn error_response(err: &WorkerError) -> worker::Result<Response> {
    let api_error = err.to_api_error();
    let payload = serde_json::to_string(&api_error)
        .map_err(|e| worker::Error::RustError(format!("error json encode failed: {e}")))?;
    let resp = Response::ok(payload)?.with_status(err.status_code());
    apply_security_headers(resp, err.retry_after_secs())
}

/// Reads and deserializes a JSON request body bounded by [`MAX_JSON_BODY_BYTES`].
///
/// # Errors
///
/// Returns [`WorkerError::BadRequest`] on read/parse failure or
/// [`WorkerError::PayloadTooLarge`] (`413`) when exceeding [`MAX_JSON_BODY_BYTES`].
pub async fn read_json_body<T: DeserializeOwned>(req: &mut Request) -> Result<T, WorkerError> {
    let bytes = req
        .bytes()
        .await
        .map_err(|err| WorkerError::BadRequest(format!("failed to read request body: {err}")))?;
    if bytes.len() > MAX_JSON_BODY_BYTES {
        return Err(WorkerError::PayloadTooLarge(format!(
            "request body exceeds {MAX_JSON_BODY_BYTES} bytes"
        )));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| WorkerError::BadRequest(format!("invalid JSON body: {err}")))
}
