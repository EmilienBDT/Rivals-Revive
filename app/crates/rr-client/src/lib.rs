//! HTTPS client for the Cloudflare Worker directory (`60s` refresh and
//! heartbeat cycle), authenticated host handshake over `iroh`, and in-app
//! session browser control RPCs.

#![forbid(unsafe_code)]

pub mod error;
pub mod session;
pub mod worker_client;

pub use error::ClientError;
pub use session::{
    ClientConnectionState, ClientIdentity, ConnectedHostSession, DEFAULT_CONTROL_RPC_TIMEOUT,
    HostConnectConfig,
};
pub use worker_client::{
    DEFAULT_DIRECTORY_REFRESH_INTERVAL, DEFAULT_WORKER_TIMEOUT, HostDirectoryHeartbeat,
    HostStatusProvider, PROTOCOL_VERSION_HEADER, PublicDirectoryMonitor,
    PublicDirectoryMonitorConfig, PublicDirectorySnapshot, PublicServerListing, WorkerClient,
    WorkerClientConfig,
};

#[cfg(test)]
mod tests {
    #[test]
    fn client_api_version_links() {
        assert_eq!(rr_api_types::API_VERSION, "v1");
        assert_eq!(rr_core::APP_AUTHOR, "EBONIGHTfr");
    }
}
