//! Lightweight online server directory backed by `SERVERS_KV`.
//!
//! Provides registration, 1-minute heartbeats with automatic TTL expiration,
//! clean deregistration, public listing, and password-verified private lookup.

pub mod service;
pub mod store;

pub use service::DirectoryService;
pub use store::{
    CloudflareKvStore, DirectoryKv, MemoryDirectoryKv, NAME_INDEX_PREFIX, NameIndexRecord,
    PRIVATE_PREFIX, PUBLIC_PREFIX, StoredServerRecord, generate_server_id,
    normalize_server_name_key, server_kv_key,
};
