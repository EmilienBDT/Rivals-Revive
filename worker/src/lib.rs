//! Rivals Revive Cloudflare Worker (100% Rust / WASM).
//!
//! Acts as the lightweight online directory for `iroh` `EndpointId` entries
//! (public server listing & private server lookup).

use worker::{Context, Env, Request, Response, Result, event};

/// Minimal HTTP entrypoint proving `worker-rs` + `rr-api-types` serialize JSON
/// cleanly on `wasm32-unknown-unknown`.
#[allow(clippy::unused_async, clippy::missing_errors_doc)]
#[event(fetch)]
pub async fn fetch(_req: Request, _env: Env, _ctx: Context) -> Result<Response> {
    Response::from_json(&rr_api_types::HealthResponse::ok())
}
