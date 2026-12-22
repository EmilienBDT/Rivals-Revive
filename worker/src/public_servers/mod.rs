//! Permanent official public server registry backed by a SQLite Durable Object.
//!
//! Coordinates live state for official `--relay-only` public server nodes.

use std::fmt;

use worker::{DurableObject, Env, Request, Response, Result, State, durable_object, wasm_bindgen};

use crate::http::{WorkerError, error_response};

/// Durable Object class bound to `OFFICIAL_SERVERS` in `wrangler.toml`.
#[durable_object]
pub struct OfficialServerRegistry {
    _state: State,
    _env: Env,
}

impl fmt::Debug for OfficialServerRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficialServerRegistry")
            .finish_non_exhaustive()
    }
}

impl DurableObject for OfficialServerRegistry {
    fn new(state: State, env: Env) -> Self {
        Self {
            _state: state,
            _env: env,
        }
    }

    #[allow(clippy::unused_async_trait_impl)]
    async fn fetch(&self, _req: Request) -> Result<Response> {
        error_response(&WorkerError::NotImplemented(
            "official server registry not yet implemented".to_owned(),
        ))
    }
}
