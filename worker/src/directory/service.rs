//! Core business logic for the online server directory: registration,
//! 1-minute heartbeats with automatic TTL expiration, clean deregistration,
//! public server listing, and password-verified private server lookup.

use std::cmp::Reverse;
use std::fmt;

use rr_api_types::{
    DIRECTORY_TTL_SECS, HeartbeatRequest, HeartbeatResponse, JoinPrivateRequest, JoinResponse,
    PROTOCOL_VERSION, PublicServersResponse, RegisterServerRequest, RegisterServerResponse,
    ServerEntry, ServerStatus, ServerVisibility, ValidationError, WORKER_HEARTBEAT_INTERVAL_SECS,
    exceeds_server_max, is_server_full,
};

use super::store::{
    DirectoryKv, NameIndexRecord, PUBLIC_PREFIX, StoredServerRecord, generate_server_id,
    normalize_server_name_key, server_kv_key,
};
use crate::auth::{
    DEFAULT_HOST_TOKEN_TTL_SECS, MIN_KV_TTL_SECS, RateLimitBucket, RateLimitPolicy, RateLimitScope,
    WasmArgon2Params, evaluate_rate_limit, extract_bearer_token, hash_password_with_params,
    rate_limit_kv_key, sign_host_token, verify_host_token, verify_password,
};
use crate::http::WorkerError;

/// Directory service orchestrating KV storage, auth tokens, password hashing, and rate limits.
pub struct DirectoryService<'a, S: DirectoryKv> {
    store: &'a S,
    host_token_secret: Option<&'a str>,
    argon2_params: WasmArgon2Params,
}

impl<S: DirectoryKv> fmt::Debug for DirectoryService<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryService")
            .field(
                "host_token_secret",
                &self.host_token_secret.map(|_| "[REDACTED]"),
            )
            .field("argon2_params", &self.argon2_params)
            .finish_non_exhaustive()
    }
}

impl<'a, S: DirectoryKv> DirectoryService<'a, S> {
    /// Creates a service bound to `store` and `host_token_secret` using WASM-calibrated `Argon2id`.
    #[must_use]
    pub const fn new(store: &'a S, host_token_secret: Option<&'a str>) -> Self {
        Self {
            store,
            host_token_secret,
            argon2_params: WasmArgon2Params::worker_default(),
        }
    }

    /// Overrides the `Argon2id` cost parameters (intended for fast native tests).
    #[must_use]
    pub const fn with_argon2_params(mut self, params: WasmArgon2Params) -> Self {
        self.argon2_params = params;
        self
    }

    /// Registers a new public or private server and returns its signed host token.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::RateLimited`] (`429`), [`WorkerError::BadRequest`] (`400`),
    /// [`WorkerError::ProtocolMismatch`] (`426`), [`WorkerError::Conflict`] (`409`),
    /// or [`WorkerError::Internal`] (`500`).
    pub async fn register_server(
        &self,
        req: RegisterServerRequest,
        client_ip: &str,
        now_unix: u64,
    ) -> Result<RegisterServerResponse, WorkerError> {
        self.enforce_rate_limit(
            RateLimitScope::RegisterIp,
            client_ip,
            RateLimitPolicy::register_per_ip(),
            now_unix,
        )
        .await?;

        req.validate()?;
        let secret = self.require_secret()?;
        let trimmed_name = req.name.trim().to_owned();
        let name_key = normalize_server_name_key(&trimmed_name);

        if self.has_active_server_for_name(&name_key, now_unix).await? {
            return Err(WorkerError::Conflict(
                "an active server already uses this name".to_owned(),
            ));
        }

        let password_hash = match (req.visibility, req.password.as_deref()) {
            (ServerVisibility::Private, Some(pwd)) => {
                Some(hash_password_with_params(pwd, self.argon2_params)?)
            }
            (ServerVisibility::Public, None) => None,
            _ => {
                return Err(WorkerError::BadRequest(
                    "invalid visibility/password combination".to_owned(),
                ));
            }
        };

        let server_id = generate_server_id(req.visibility)?;
        let expires_at_unix = now_unix.saturating_add(DIRECTORY_TTL_SECS);
        let record = StoredServerRecord {
            id: server_id.clone(),
            name: trimmed_name,
            visibility: req.visibility,
            official: false,
            current_players: 0,
            max_players: req.max_players,
            status: ServerStatus::Online,
            endpoint: req.endpoint,
            protocol_version: PROTOCOL_VERSION,
            updated_at_unix: now_unix,
            expires_at_unix,
            password_hash,
        };
        let index = NameIndexRecord {
            server_id: server_id.clone(),
            visibility: req.visibility,
            expires_at_unix,
        };

        let host_token = sign_host_token(
            secret,
            &server_id,
            now_unix,
            DEFAULT_HOST_TOKEN_TTL_SECS,
            false,
        )?;

        self.write_json_ttl(&server_kv_key(&server_id)?, &record, DIRECTORY_TTL_SECS)
            .await?;
        self.write_json_ttl(&name_key, &index, DIRECTORY_TTL_SECS)
            .await?;

        Ok(RegisterServerResponse {
            server_id,
            host_token,
            heartbeat_interval_secs: WORKER_HEARTBEAT_INTERVAL_SECS,
            ttl_secs: DIRECTORY_TTL_SECS,
        })
    }

    /// Renews a server's TTL (`150s`) and updates player count, status, and optional endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::Unauthorized`] (`401`), [`WorkerError::RateLimited`] (`429`),
    /// [`WorkerError::BadRequest`] (`400`), [`WorkerError::NotFound`] (`404`),
    /// or [`WorkerError::Internal`] (`500`).
    pub async fn heartbeat_server(
        &self,
        server_id: &str,
        auth_header: Option<&str>,
        req: HeartbeatRequest,
        now_unix: u64,
    ) -> Result<HeartbeatResponse, WorkerError> {
        let secret = self.require_secret()?;
        let bearer = extract_bearer_token(auth_header)?;
        verify_host_token(secret, bearer, server_id, now_unix)?;

        self.enforce_rate_limit(
            RateLimitScope::HeartbeatServer,
            server_id,
            RateLimitPolicy::heartbeat_per_server(),
            now_unix,
        )
        .await?;

        req.validate()?;
        let key = server_kv_key(server_id)?;
        let Some(mut record) = self.read_json::<StoredServerRecord>(&key).await? else {
            return Err(WorkerError::NotFound(
                "server not found or expired".to_owned(),
            ));
        };
        if record.expires_at_unix <= now_unix {
            return Err(WorkerError::NotFound(
                "server not found or expired".to_owned(),
            ));
        }
        if exceeds_server_max(req.current_players, record.max_players) {
            return Err(WorkerError::from(
                ValidationError::CurrentPlayersExceedsMax {
                    current: req.current_players,
                    max: record.max_players,
                },
            ));
        }

        record.current_players = req.current_players;
        record.status = if req.status == ServerStatus::Online
            && is_server_full(req.current_players, record.max_players)
        {
            ServerStatus::Full
        } else {
            req.status
        };
        if let Some(endpoint) = req.endpoint {
            record.endpoint = endpoint;
        }
        record.updated_at_unix = now_unix;
        record.expires_at_unix = now_unix.saturating_add(DIRECTORY_TTL_SECS);

        let name_key = normalize_server_name_key(&record.name);
        let index = NameIndexRecord {
            server_id: record.id.clone(),
            visibility: record.visibility,
            expires_at_unix: record.expires_at_unix,
        };

        self.write_json_ttl(&key, &record, DIRECTORY_TTL_SECS)
            .await?;
        self.write_json_ttl(&name_key, &index, DIRECTORY_TTL_SECS)
            .await?;

        Ok(HeartbeatResponse {
            ok: true,
            next_ttl_secs: DIRECTORY_TTL_SECS,
        })
    }

    /// Cleanly removes an active server entry and releases its name index.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::Unauthorized`] (`401`), [`WorkerError::NotFound`] (`404`),
    /// or [`WorkerError::Internal`] (`500`).
    pub async fn deregister_server(
        &self,
        server_id: &str,
        auth_header: Option<&str>,
        now_unix: u64,
    ) -> Result<(), WorkerError> {
        let secret = self.require_secret()?;
        let bearer = extract_bearer_token(auth_header)?;
        verify_host_token(secret, bearer, server_id, now_unix)?;

        let key = server_kv_key(server_id)?;
        let Some(record) = self.read_json::<StoredServerRecord>(&key).await? else {
            return Err(WorkerError::NotFound(
                "server not found or expired".to_owned(),
            ));
        };
        if record.expires_at_unix <= now_unix {
            return Err(WorkerError::NotFound(
                "server not found or expired".to_owned(),
            ));
        }

        let name_key = normalize_server_name_key(&record.name);
        self.store.delete(&key).await?;
        self.store.delete(&name_key).await?;
        Ok(())
    }

    /// Lists all active public servers; private servers are structurally excluded.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::RateLimited`] (`429`) or [`WorkerError::Internal`] (`500`).
    pub async fn list_public_servers(
        &self,
        client_ip: &str,
        now_unix: u64,
    ) -> Result<PublicServersResponse, WorkerError> {
        self.enforce_rate_limit(
            RateLimitScope::PublicListIp,
            client_ip,
            RateLimitPolicy::public_list_per_ip(),
            now_unix,
        )
        .await?;

        let keys = self.store.list_prefix(PUBLIC_PREFIX).await?;
        let mut servers: Vec<ServerEntry> = Vec::with_capacity(keys.len());

        for key in keys {
            let Some(record) = self.read_json::<StoredServerRecord>(&key).await? else {
                continue;
            };
            if record.visibility != ServerVisibility::Public || record.expires_at_unix <= now_unix {
                continue;
            }
            servers.push(record.to_server_entry());
        }

        servers.sort_by(|a, b| {
            Reverse(a.official)
                .cmp(&Reverse(b.official))
                .then_with(|| Reverse(a.updated_at_unix).cmp(&Reverse(b.updated_at_unix)))
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(PublicServersResponse {
            servers,
            server_time_unix: now_unix,
        })
    }

    /// Resolves a password-protected private server and returns its `iroh` endpoint info.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::RateLimited`] (`429`), [`WorkerError::BadRequest`] (`400`),
    /// [`WorkerError::ProtocolMismatch`] (`426`), [`WorkerError::NotFound`] (`404`),
    /// [`WorkerError::InvalidPassword`] (`403`), [`WorkerError::ServerFull`] (`409`),
    /// or [`WorkerError::Internal`] (`500`).
    pub async fn join_private_server(
        &self,
        req: JoinPrivateRequest,
        client_ip: &str,
        now_unix: u64,
    ) -> Result<JoinResponse, WorkerError> {
        let normalized_name = req.server_name.trim().to_ascii_lowercase();
        self.enforce_rate_limit(
            RateLimitScope::PrivateJoinIp,
            client_ip,
            RateLimitPolicy::private_join_per_ip(),
            now_unix,
        )
        .await?;
        self.enforce_rate_limit(
            RateLimitScope::PrivateJoinServer,
            &normalized_name,
            RateLimitPolicy::private_join_per_server(),
            now_unix,
        )
        .await?;

        req.validate()?;
        let name_key = normalize_server_name_key(&req.server_name);
        let Some(index) = self.read_json::<NameIndexRecord>(&name_key).await? else {
            return Err(WorkerError::NotFound("private server not found".to_owned()));
        };
        if index.expires_at_unix <= now_unix || index.visibility != ServerVisibility::Private {
            return Err(WorkerError::NotFound("private server not found".to_owned()));
        }

        let key = server_kv_key(&index.server_id)?;
        let Some(record) = self.read_json::<StoredServerRecord>(&key).await? else {
            return Err(WorkerError::NotFound("private server not found".to_owned()));
        };
        if record.expires_at_unix <= now_unix || record.visibility != ServerVisibility::Private {
            return Err(WorkerError::NotFound("private server not found".to_owned()));
        }

        let Some(stored_hash) = record.password_hash.as_deref() else {
            return Err(WorkerError::Internal(
                "private server missing password hash".to_owned(),
            ));
        };
        if !verify_password(&req.password, stored_hash)? {
            return Err(WorkerError::InvalidPassword(
                "invalid server password".to_owned(),
            ));
        }

        if record.status == ServerStatus::Full
            || is_server_full(record.current_players, record.max_players)
        {
            return Err(WorkerError::ServerFull("server is full".to_owned()));
        }

        Ok(JoinResponse {
            server_id: record.id,
            server_name: record.name,
            visibility: record.visibility,
            current_players: record.current_players,
            max_players: record.max_players,
            endpoint: record.endpoint,
            protocol_version: record.protocol_version,
        })
    }

    fn require_secret(&self) -> Result<&'a str, WorkerError> {
        self.host_token_secret.ok_or_else(|| {
            WorkerError::Internal("HOST_TOKEN_SECRET binding is not configured".to_owned())
        })
    }

    async fn has_active_server_for_name(
        &self,
        name_key: &str,
        now_unix: u64,
    ) -> Result<bool, WorkerError> {
        let Some(index) = self.read_json::<NameIndexRecord>(name_key).await? else {
            return Ok(false);
        };
        if index.expires_at_unix <= now_unix {
            return Ok(false);
        }
        let Ok(key) = server_kv_key(&index.server_id) else {
            return Ok(false);
        };
        let Some(record) = self.read_json::<StoredServerRecord>(&key).await? else {
            return Ok(false);
        };
        Ok(record.expires_at_unix > now_unix)
    }

    async fn enforce_rate_limit(
        &self,
        scope: RateLimitScope,
        key_material: &str,
        policy: RateLimitPolicy,
        now_unix: u64,
    ) -> Result<(), WorkerError> {
        let key = rate_limit_kv_key(scope, key_material);
        let existing = self.read_json::<RateLimitBucket>(&key).await?;
        let updated = evaluate_rate_limit(existing, policy, now_unix)?;
        let ttl = updated
            .reset_at_unix
            .saturating_sub(now_unix)
            .max(MIN_KV_TTL_SECS);
        self.write_json_ttl(&key, &updated, ttl).await
    }

    async fn read_json<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>, WorkerError> {
        let Some(raw) = self.store.get_str(key).await? else {
            return Ok(None);
        };
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|err| WorkerError::Internal(format!("KV JSON decode failed: {err}")))
    }

    async fn write_json_ttl<T: serde::Serialize>(
        &self,
        key: &str,
        value: &T,
        ttl_secs: u64,
    ) -> Result<(), WorkerError> {
        let encoded = serde_json::to_string(value)
            .map_err(|err| WorkerError::Internal(format!("KV JSON encode failed: {err}")))?;
        self.store.put_str_ttl(key, encoded, ttl_secs).await
    }
}
