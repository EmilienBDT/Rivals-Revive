//! Coordinates live state for official `--relay-only` public server nodes via
//! the `OfficialServerRegistry` SQLite Durable Object.

pub mod registry;
pub mod state;

pub use registry::{
    OfficialServerRegistry, fetch_official_public_servers, forward_official_deregister,
    forward_official_heartbeat,
};
pub use state::{
    DEFAULT_OFFICIAL_TTL_SECS, MAX_OFFICIAL_SERVERS, OFFICIAL_REGISTRY_OBJECT_NAME,
    OFFICIAL_SERVER_ID_PREFIX, OFFICIAL_STORAGE_KEY, OfficialHeartbeatRequest,
    OfficialRegistryState, OfficialServerRecord, merge_with_community_servers,
};
