//! Rivals Revive Cloudflare Worker (100% Rust / WASM).
//!
//! Acts as the lightweight online directory for `iroh` `EndpointId` entries
//! (public server listing & private server lookup) with versioned `/api/v1`
//! routes, centralized JSON error handling, and security headers.

pub mod auth;
pub mod directory;
pub mod http;
pub mod public_servers;

use rr_api_types::{
    HealthResponse, HeartbeatRequest, JoinPrivateRequest, PublicServersResponse,
    RegisterServerRequest,
};
use serde_json::json;
use worker::{Context, Date, Env, Request, Response, Result, event};

use crate::auth::{extract_bearer_token, extract_client_ip, verify_official_token};
use crate::directory::{CloudflareKvStore, DirectoryService};
use crate::http::{
    PROTOCOL_VERSION_HEADER, RouteTarget, WorkerError, error_response, json_response, match_route,
    read_json_body, validate_protocol_header,
};
use crate::public_servers::{
    OfficialHeartbeatRequest, fetch_official_public_servers, forward_official_deregister,
    forward_official_heartbeat, merge_with_community_servers,
};

const SERVERS_KV_BINDING: &str = "SERVERS_KV";
const HOST_TOKEN_SECRET_BINDING: &str = "HOST_TOKEN_SECRET";
const OFFICIAL_HOST_TOKEN_BINDING: &str = "OFFICIAL_HOST_TOKEN";

/// Main HTTP entrypoint for the Cloudflare Worker.
///
/// # Errors
///
/// Returns a `worker::Error` only if serializing the fallback `500` JSON response fails.
#[event(fetch)]
pub async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    match dispatch(&mut req, &env).await {
        Ok(resp) => Ok(resp),
        Err(err) => error_response(&WorkerError::Internal(err.to_string())),
    }
}

async fn dispatch(req: &mut Request, env: &Env) -> Result<Response> {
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

    if route == RouteTarget::Health {
        return json_response(200, &HealthResponse::ok());
    }

    let now_unix = Date::now().as_millis() / 1_000;
    let auth_header = req.headers().get("authorization")?;

    if matches!(
        route,
        RouteTarget::OfficialHeartbeat | RouteTarget::OfficialDeregister { .. }
    ) {
        return match dispatch_official(req, env, route, auth_header.as_deref()).await {
            Ok(resp) => Ok(resp),
            Err(err) => error_response(&err),
        };
    }

    let kv = match env.kv(SERVERS_KV_BINDING) {
        Ok(kv) => kv,
        Err(err) => {
            return error_response(&WorkerError::Internal(format!(
                "missing KV binding {SERVERS_KV_BINDING}: {err}"
            )));
        }
    };
    let store = CloudflareKvStore::new(&kv);
    let secret = env
        .secret(HOST_TOKEN_SECRET_BINDING)
        .ok()
        .map(|s| s.to_string());
    let service = DirectoryService::new(&store, secret.as_deref());
    let client_ip = extract_client_ip(
        req.headers().get("cf-connecting-ip")?.as_deref(),
        req.headers().get("x-forwarded-for")?.as_deref(),
    );

    match dispatch_directory(
        req,
        env,
        &service,
        route,
        &client_ip,
        auth_header.as_deref(),
        now_unix,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(err) => error_response(&err),
    }
}

async fn dispatch_official(
    req: &mut Request,
    env: &Env,
    route: RouteTarget,
    auth_header: Option<&str>,
) -> std::result::Result<Response, WorkerError> {
    let expected = env
        .secret(OFFICIAL_HOST_TOKEN_BINDING)
        .map(|s| s.to_string())
        .map_err(|err| {
            WorkerError::Internal(format!(
                "missing secret binding {OFFICIAL_HOST_TOKEN_BINDING}: {err}"
            ))
        })?;
    let presented = extract_bearer_token(auth_header)?;
    verify_official_token(presented, &expected)?;

    match route {
        RouteTarget::OfficialHeartbeat => {
            let payload: OfficialHeartbeatRequest = read_json_body(req).await?;
            payload.validate()?;
            let body = forward_official_heartbeat(env, &payload).await?;
            json_response(200, &body).map_err(|err| WorkerError::Internal(err.to_string()))
        }
        RouteTarget::OfficialDeregister { server_id } => {
            forward_official_deregister(env, &server_id).await?;
            json_response(200, &json!({ "ok": true }))
                .map_err(|err| WorkerError::Internal(err.to_string()))
        }
        _ => Err(WorkerError::NotFound("route not found".to_owned())),
    }
}

async fn dispatch_directory(
    req: &mut Request,
    env: &Env,
    service: &DirectoryService<'_, CloudflareKvStore<'_>>,
    route: RouteTarget,
    client_ip: &str,
    auth_header: Option<&str>,
    now_unix: u64,
) -> std::result::Result<Response, WorkerError> {
    match route {
        RouteTarget::ListPublicServers => {
            let community = service.list_public_servers(client_ip, now_unix).await?;
            let official = fetch_official_public_servers(env).await?;
            let body = PublicServersResponse {
                servers: merge_with_community_servers(official, community.servers),
                server_time_unix: now_unix,
            };
            json_response(200, &body).map_err(|err| WorkerError::Internal(err.to_string()))
        }
        RouteTarget::RegisterServer => {
            let payload: RegisterServerRequest = read_json_body(req).await?;
            let body = service
                .register_server(payload, client_ip, now_unix)
                .await?;
            json_response(201, &body).map_err(|err| WorkerError::Internal(err.to_string()))
        }
        RouteTarget::JoinPrivateServer => {
            let payload: JoinPrivateRequest = read_json_body(req).await?;
            let body = service
                .join_private_server(payload, client_ip, now_unix)
                .await?;
            json_response(200, &body).map_err(|err| WorkerError::Internal(err.to_string()))
        }
        RouteTarget::Heartbeat { server_id } => {
            let payload: HeartbeatRequest = read_json_body(req).await?;
            let body = service
                .heartbeat_server(&server_id, auth_header, payload, now_unix)
                .await?;
            json_response(200, &body).map_err(|err| WorkerError::Internal(err.to_string()))
        }
        RouteTarget::DeregisterServer { server_id } => {
            service
                .deregister_server(&server_id, auth_header, now_unix)
                .await?;
            json_response(200, &json!({ "ok": true }))
                .map_err(|err| WorkerError::Internal(err.to_string()))
        }
        _ => Err(WorkerError::NotFound("route not found".to_owned())),
    }
}
