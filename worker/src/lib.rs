//! Rivals Revive Cloudflare Worker (100% Rust / WASM).
//!
//! Acts as the lightweight online directory for `iroh` `EndpointId` entries
//! (public server listing & private server lookup) with versioned `/api/v1`
//! routes, centralized JSON error handling, and security headers.

pub mod auth;
pub mod directory;
pub mod http;
pub mod public_servers;

use rr_api_types::HealthResponse;
use worker::{Context, Env, Request, Response, Result, event};

use crate::http::{
    PROTOCOL_VERSION_HEADER, RouteTarget, WorkerError, error_response, json_response, match_route,
    validate_protocol_header,
};

/// Main HTTP entrypoint for the Cloudflare Worker.
///
/// # Errors
///
/// Returns a `worker::Error` only if serializing the fallback `500` JSON response fails.
#[event(fetch)]
pub async fn fetch(req: Request, _env: Env, _ctx: Context) -> Result<Response> {
    let outcome = dispatch(&req);
    match outcome {
        Ok(resp) => Ok(resp),
        Err(err) => error_response(&WorkerError::Internal(err.to_string())),
    }
}

fn dispatch(req: &Request) -> Result<Response> {
    let protocol_header = req.headers().get(PROTOCOL_VERSION_HEADER)?;
    if let Err(err) = validate_protocol_header(protocol_header.as_deref()) {
        return error_response(&err);
    }

    let method = req.method().to_string();
    let path = req.path();
    let route = match match_route(&method, &path) {
        Ok(route) => route,
        Err(err) => return error_response(&err),
    };

    match route {
        RouteTarget::Health => json_response(200, &HealthResponse::ok()),
        RouteTarget::ListPublicServers => error_response(&directory::handle_unimplemented(
            "GET /api/v1/servers/public",
        )),
        RouteTarget::RegisterServer => {
            error_response(&directory::handle_unimplemented("POST /api/v1/servers"))
        }
        RouteTarget::JoinPrivateServer => error_response(&directory::handle_unimplemented(
            "POST /api/v1/servers/private/join",
        )),
        RouteTarget::Heartbeat { .. } => error_response(&directory::handle_unimplemented(
            "POST /api/v1/servers/{id}/heartbeat",
        )),
        RouteTarget::DeregisterServer { .. } => error_response(&directory::handle_unimplemented(
            "DELETE /api/v1/servers/{id}",
        )),
    }
}
