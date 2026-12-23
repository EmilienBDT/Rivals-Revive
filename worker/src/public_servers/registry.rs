//! Cloudflare SQLite Durable Object (`OfficialServerRegistry`) and Worker stub
//! helpers for managing official permanent public servers.

use std::fmt;
use std::time::Duration;

use rr_api_types::{HeartbeatResponse, ServerEntry};
use serde_json::json;
use worker::{
    Date, DurableObject, Env, Headers, Method, Request, RequestInit, Response, Result, State,
    durable_object, wasm_bindgen,
};

use super::state::{
    DEFAULT_OFFICIAL_TTL_SECS, OFFICIAL_REGISTRY_OBJECT_NAME, OFFICIAL_STORAGE_KEY,
    OfficialHeartbeatRequest, OfficialRegistryState,
};
use crate::http::{WorkerError, error_response, json_response, read_json_body};

const DO_BINDING_NAME: &str = "OFFICIAL_SERVERS";
const INTERNAL_ORIGIN: &str = "https://official-registry";
const INTERNAL_LIST_PATH: &str = "/internal/list";
const INTERNAL_HEARTBEAT_PATH: &str = "/internal/heartbeat";
const INTERNAL_SERVERS_PREFIX: &str = "/internal/servers/";

/// Durable Object class bound to `OFFICIAL_SERVERS` in `wrangler.toml`.
#[durable_object]
pub struct OfficialServerRegistry {
    state: State,
    _env: Env,
}

impl fmt::Debug for OfficialServerRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficialServerRegistry")
            .finish_non_exhaustive()
    }
}

impl OfficialServerRegistry {
    async fn load_state(&self) -> Result<OfficialRegistryState> {
        Ok(self
            .state
            .storage()
            .get::<OfficialRegistryState>(OFFICIAL_STORAGE_KEY)
            .await?
            .unwrap_or_default())
    }

    async fn save_state(&self, registry: &OfficialRegistryState) -> Result<()> {
        self.state
            .storage()
            .put(OFFICIAL_STORAGE_KEY, registry)
            .await
    }

    async fn schedule_next_alarm(
        &self,
        registry: &OfficialRegistryState,
        now_unix: u64,
    ) -> Result<()> {
        if let Some(next_exp) = registry.next_expiration_unix() {
            let delay_secs = next_exp.saturating_sub(now_unix).max(1);
            self.state
                .storage()
                .set_alarm(Duration::from_secs(delay_secs))
                .await?;
        }
        Ok(())
    }

    async fn handle_list(&self, now_unix: u64) -> Result<Response> {
        let mut registry = self.load_state().await?;
        if registry.prune_expired(now_unix) > 0 {
            self.save_state(&registry).await?;
        }
        let entries = registry.list_active_entries(now_unix);
        json_response(200, &entries)
    }

    async fn handle_heartbeat(&self, req: &mut Request, now_unix: u64) -> Result<Response> {
        let payload: OfficialHeartbeatRequest = match read_json_body(req).await {
            Ok(payload) => payload,
            Err(err) => return error_response(&err),
        };
        let mut registry = self.load_state().await?;
        if let Err(err) = registry.upsert_heartbeat(payload, now_unix) {
            return error_response(&err);
        }
        self.save_state(&registry).await?;
        self.schedule_next_alarm(&registry, now_unix).await?;
        json_response(
            200,
            &HeartbeatResponse {
                ok: true,
                next_ttl_secs: DEFAULT_OFFICIAL_TTL_SECS,
            },
        )
    }

    async fn handle_delete(&self, server_id: &str) -> Result<Response> {
        let mut registry = self.load_state().await?;
        if !registry.remove(server_id) {
            return error_response(&WorkerError::NotFound(
                "official server not found".to_owned(),
            ));
        }
        self.save_state(&registry).await?;
        json_response(200, &json!({ "ok": true }))
    }
}

impl DurableObject for OfficialServerRegistry {
    fn new(state: State, env: Env) -> Self {
        Self { state, _env: env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let now_unix = Date::now().as_millis() / 1_000;
        let path = req.path();
        let method = req.method();

        let result = match (method, path.as_str()) {
            (Method::Get, INTERNAL_LIST_PATH) => self.handle_list(now_unix).await,
            (Method::Post, INTERNAL_HEARTBEAT_PATH) => {
                self.handle_heartbeat(&mut req, now_unix).await
            }
            (Method::Delete, p) if p.starts_with(INTERNAL_SERVERS_PREFIX) => {
                let server_id = &p[INTERNAL_SERVERS_PREFIX.len()..];
                self.handle_delete(server_id).await
            }
            _ => error_response(&WorkerError::NotFound(format!(
                "unknown internal registry route: {path}"
            ))),
        };

        match result {
            Ok(resp) => Ok(resp),
            Err(err) => error_response(&WorkerError::Internal(err.to_string())),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        let now_unix = Date::now().as_millis() / 1_000;
        let mut registry = self.load_state().await?;
        if registry.prune_expired(now_unix) > 0 {
            self.save_state(&registry).await?;
        }
        self.schedule_next_alarm(&registry, now_unix).await?;
        Response::empty()
    }
}

/// Fetches all active official public servers from the singleton Durable Object.
///
/// # Errors
///
/// Returns [`WorkerError::Internal`] if the Durable Object binding or RPC call fails.
pub async fn fetch_official_public_servers(
    env: &Env,
) -> std::result::Result<Vec<ServerEntry>, WorkerError> {
    let stub = registry_stub(env)?;
    let url = format!("{INTERNAL_ORIGIN}{INTERNAL_LIST_PATH}");
    let mut resp = stub
        .fetch_with_str(&url)
        .await
        .map_err(|err| WorkerError::Internal(format!("official registry list failed: {err}")))?;
    if resp.status_code() >= 400 {
        return Err(WorkerError::Internal(format!(
            "official registry list returned HTTP {}",
            resp.status_code()
        )));
    }
    resp.json::<Vec<ServerEntry>>().await.map_err(|err| {
        WorkerError::Internal(format!("official registry list decode failed: {err}"))
    })
}

/// Forwards a validated official node heartbeat to the Durable Object registry.
///
/// # Errors
///
/// Returns a [`WorkerError`] mapped from the Durable Object response or RPC failure.
pub async fn forward_official_heartbeat(
    env: &Env,
    payload: &OfficialHeartbeatRequest,
) -> std::result::Result<HeartbeatResponse, WorkerError> {
    let stub = registry_stub(env)?;
    let body = serde_json::to_string(payload)
        .map_err(|err| WorkerError::Internal(format!("heartbeat encode failed: {err}")))?;
    let headers = Headers::new();
    headers
        .set("content-type", "application/json")
        .map_err(|err| WorkerError::Internal(err.to_string()))?;

    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body)));

    let url = format!("{INTERNAL_ORIGIN}{INTERNAL_HEARTBEAT_PATH}");
    let req = Request::new_with_init(&url, &init)
        .map_err(|err| WorkerError::Internal(format!("heartbeat request build failed: {err}")))?;
    let mut resp = stub.fetch_with_request(req).await.map_err(|err| {
        WorkerError::Internal(format!("official registry heartbeat failed: {err}"))
    })?;

    if resp.status_code() >= 400 {
        let msg = resp.text().await.unwrap_or_default();
        return Err(match resp.status_code() {
            400 | 426 => WorkerError::BadRequest(msg),
            409 => WorkerError::Conflict(msg),
            _ => WorkerError::Internal(format!(
                "official registry heartbeat returned HTTP {}",
                resp.status_code()
            )),
        });
    }

    resp.json::<HeartbeatResponse>()
        .await
        .map_err(|err| WorkerError::Internal(format!("heartbeat decode failed: {err}")))
}

/// Removes an official server entry from the Durable Object registry.
///
/// # Errors
///
/// Returns [`WorkerError::NotFound`] (`404`) if absent, or [`WorkerError::Internal`] on RPC error.
pub async fn forward_official_deregister(
    env: &Env,
    server_id: &str,
) -> std::result::Result<(), WorkerError> {
    let stub = registry_stub(env)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Delete);

    let url = format!("{INTERNAL_ORIGIN}{INTERNAL_SERVERS_PREFIX}{server_id}");
    let req = Request::new_with_init(&url, &init)
        .map_err(|err| WorkerError::Internal(format!("deregister request build failed: {err}")))?;
    let resp = stub
        .fetch_with_request(req)
        .await
        .map_err(|err| WorkerError::Internal(format!("official registry delete failed: {err}")))?;

    if resp.status_code() == 404 {
        return Err(WorkerError::NotFound(
            "official server not found".to_owned(),
        ));
    }
    if resp.status_code() >= 400 {
        return Err(WorkerError::Internal(format!(
            "official registry delete returned HTTP {}",
            resp.status_code()
        )));
    }
    Ok(())
}

fn registry_stub(env: &Env) -> std::result::Result<worker::Stub, WorkerError> {
    let ns = env.durable_object(DO_BINDING_NAME).map_err(|err| {
        WorkerError::Internal(format!("missing DO binding {DO_BINDING_NAME}: {err}"))
    })?;
    ns.get_by_name(OFFICIAL_REGISTRY_OBJECT_NAME)
        .map_err(|err| WorkerError::Internal(format!("failed to obtain DO stub: {err}")))
}
