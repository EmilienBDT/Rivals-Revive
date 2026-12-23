//! Integration tests for [`rr_client::WorkerClient`], [`rr_client::PublicDirectoryMonitor`],
//! and [`rr_client::HostDirectoryHeartbeat`] against a local HTTP/1.1 mock Worker.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rr_api_types::{
    ApiError, ApiErrorCode, DEFAULT_MAX_PLAYERS, DIRECTORY_TTL_SECS, HealthResponse,
    HeartbeatResponse, IROH_ALPN_STR, IrohEndpointInfo, JoinResponse, PROTOCOL_VERSION,
    PublicServersResponse, RegisterServerRequest, RegisterServerResponse, ServerEntry,
    ServerStatus, ServerVisibility, WORKER_HEARTBEAT_INTERVAL_SECS,
};
use rr_client::{
    ClientError, DEFAULT_DIRECTORY_REFRESH_INTERVAL, HostDirectoryHeartbeat,
    PROTOCOL_VERSION_HEADER, PublicDirectoryMonitor, PublicDirectoryMonitorConfig, WorkerClient,
    WorkerClientConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

type TestResult = Result<(), Box<dyn Error>>;

fn sample_endpoint(relay_only: bool) -> IrohEndpointInfo {
    IrohEndpointInfo {
        endpoint_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        relay_url: Some("https://relay.example.com".to_owned()),
        relay_only,
        alpn: IROH_ALPN_STR.to_owned(),
    }
}

#[derive(Default)]
struct MockState {
    public_fetches: AtomicU64,
    heartbeats: AtomicU64,
    deregisters: AtomicU64,
    last_proto_header: Mutex<Option<String>>,
    last_auth_header: Mutex<Option<String>>,
    private_mode: Mutex<PrivateMode>,
}

#[derive(Clone, Copy, Default)]
enum PrivateMode {
    #[default]
    Ok,
    InvalidPassword,
    NotFound,
    ServerFull,
    ProtocolMismatch,
    RateLimited,
}

struct MockWorker {
    url: String,
    state: Arc<MockState>,
    task: JoinHandle<()>,
}

impl MockWorker {
    async fn start() -> Result<Self, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(MockState::default());
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st_c = Arc::clone(&st);
                tokio::spawn(async move {
                    let _ = handle_http_conn(stream, st_c).await;
                });
            }
        });
        Ok(Self {
            url: format!("http://{addr}"),
            state,
            task,
        })
    }

    fn stop(self) {
        self.task.abort();
    }
}

async fn handle_http_conn(
    mut stream: TcpStream,
    state: Arc<MockState>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut buf = vec![0u8; 8192];
    let mut read = 0usize;
    let header_end = loop {
        let n = stream.read(&mut buf[read..]).await?;
        if n == 0 {
            return Ok(());
        }
        read += n;
        if let Some(pos) = find_header_end(&buf[..read]) {
            break pos;
        }
        if read == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len = 0usize;
    let mut proto_header = None;
    let mut auth_header = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0);
            } else if kl == PROTOCOL_VERSION_HEADER {
                proto_header = Some(val);
            } else if kl == "authorization" {
                auth_header = Some(val);
            }
        }
    }

    let body_start = header_end + 4;
    while read < body_start + content_len {
        let n = stream.read(&mut buf[read..]).await?;
        if n == 0 {
            break;
        }
        read += n;
    }

    *state.last_proto_header.lock().await = proto_header;
    *state.last_auth_header.lock().await = auth_header.clone();

    let (status, extra_headers, body) =
        route_mock(method, path, auth_header.as_deref(), &state).await;
    let resp = format!(
        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{extra_headers}\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}

async fn route_mock(
    method: &str,
    path: &str,
    auth: Option<&str>,
    state: &MockState,
) -> (u16, String, String) {
    match (method, path) {
        ("GET", "/api/v1/health") => (
            200,
            String::new(),
            serde_json::to_string(&HealthResponse::ok()).unwrap_or_default(),
        ),
        ("GET", "/api/v1/servers/public") => {
            state.public_fetches.fetch_add(1, Ordering::Relaxed);
            let payload = PublicServersResponse {
                servers: vec![ServerEntry {
                    id: "off_eu_1".to_owned(),
                    name: "Official AllDrive".to_owned(),
                    visibility: ServerVisibility::Public,
                    official: true,
                    current_players: 7,
                    max_players: DEFAULT_MAX_PLAYERS,
                    status: ServerStatus::Online,
                    endpoint: sample_endpoint(true),
                    protocol_version: PROTOCOL_VERSION,
                    updated_at_unix: 1_797_966_000,
                }],
                server_time_unix: 1_797_966_001,
            };
            (
                200,
                String::new(),
                serde_json::to_string(&payload).unwrap_or_default(),
            )
        }
        ("POST", "/api/v1/servers/private/join") => {
            mock_private_join(*state.private_mode.lock().await)
        }
        ("POST", "/api/v1/servers") => {
            let payload = RegisterServerResponse {
                server_id: "srv_host_1".to_owned(),
                host_token: "tok_secret_123".to_owned(),
                heartbeat_interval_secs: WORKER_HEARTBEAT_INTERVAL_SECS,
                ttl_secs: DIRECTORY_TTL_SECS,
            };
            (
                201,
                String::new(),
                serde_json::to_string(&payload).unwrap_or_default(),
            )
        }
        ("POST", "/api/v1/servers/srv_host_1/heartbeat") => {
            if auth != Some("Bearer tok_secret_123") {
                return (
                    401,
                    String::new(),
                    serde_json::to_string(&ApiError::new(
                        ApiErrorCode::Unauthorized,
                        "bad bearer token",
                    ))
                    .unwrap_or_default(),
                );
            }
            state.heartbeats.fetch_add(1, Ordering::Relaxed);
            let payload = HeartbeatResponse {
                ok: true,
                next_ttl_secs: DIRECTORY_TTL_SECS,
            };
            (
                200,
                String::new(),
                serde_json::to_string(&payload).unwrap_or_default(),
            )
        }
        ("DELETE", "/api/v1/servers/srv_host_1") => {
            if auth != Some("Bearer tok_secret_123") {
                return (
                    401,
                    String::new(),
                    serde_json::to_string(&ApiError::new(
                        ApiErrorCode::Unauthorized,
                        "bad bearer token",
                    ))
                    .unwrap_or_default(),
                );
            }
            state.deregisters.fetch_add(1, Ordering::Relaxed);
            (200, String::new(), r#"{"ok":true}"#.to_owned())
        }
        _ => (
            404,
            String::new(),
            serde_json::to_string(&ApiError::new(ApiErrorCode::ServerNotFound, "unknown"))
                .unwrap_or_default(),
        ),
    }
}

fn mock_private_join(mode: PrivateMode) -> (u16, String, String) {
    let json = |err: ApiError| serde_json::to_string(&err).unwrap_or_default();
    match mode {
        PrivateMode::Ok => {
            let payload = JoinResponse {
                server_id: "srv_priv".to_owned(),
                server_name: "Secret Drift".to_owned(),
                visibility: ServerVisibility::Private,
                current_players: 1,
                max_players: 6,
                endpoint: sample_endpoint(false),
                protocol_version: PROTOCOL_VERSION,
            };
            (
                200,
                String::new(),
                serde_json::to_string(&payload).unwrap_or_default(),
            )
        }
        PrivateMode::InvalidPassword => (
            403,
            String::new(),
            json(ApiError::new(
                ApiErrorCode::InvalidPassword,
                "invalid password",
            )),
        ),
        PrivateMode::NotFound => (
            404,
            String::new(),
            json(ApiError::new(ApiErrorCode::ServerNotFound, "not found")),
        ),
        PrivateMode::ServerFull => (
            409,
            String::new(),
            json(ApiError::new(ApiErrorCode::ServerFull, "server full")),
        ),
        PrivateMode::ProtocolMismatch => (
            426,
            String::new(),
            json(ApiError::new(
                ApiErrorCode::ProtocolMismatch,
                "version mismatch",
            )),
        ),
        PrivateMode::RateLimited => (
            429,
            "retry-after: 15\r\n".to_owned(),
            json(ApiError::rate_limited("slow down", 15)),
        ),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[tokio::test]
async fn health_and_public_servers_listing_roundtrip() -> TestResult {
    let mock = MockWorker::start().await?;
    let client = WorkerClient::new(&WorkerClientConfig::local_test(&mock.url))?;

    let health = client.health().await?;
    assert_eq!(health.status, "ok");
    assert_eq!(health.protocol_version, PROTOCOL_VERSION);
    assert_eq!(
        *mock.state.last_proto_header.lock().await,
        Some(PROTOCOL_VERSION.to_string())
    );

    let list = client.list_public_servers().await?;
    assert_eq!(list.servers.len(), 1);
    assert_eq!(list.servers[0].id, "off_eu_1");
    assert_eq!(list.servers[0].max_players, 0);
    assert_eq!(list.servers[0].current_players, 7);
    assert!(list.servers[0].official);

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn private_join_maps_all_directory_error_variants() -> TestResult {
    let mock = MockWorker::start().await?;
    let client = WorkerClient::new(&WorkerClientConfig::local_test(&mock.url))?;

    let ok = client
        .join_private_server("Secret Drift", "pass-1234")
        .await?;
    assert_eq!(ok.server_id, "srv_priv");
    assert_eq!(ok.visibility, ServerVisibility::Private);

    *mock.state.private_mode.lock().await = PrivateMode::InvalidPassword;
    assert!(matches!(
        client
            .join_private_server("Secret Drift", "wrong-pass")
            .await,
        Err(ClientError::InvalidPassword)
    ));

    *mock.state.private_mode.lock().await = PrivateMode::NotFound;
    assert!(matches!(
        client
            .join_private_server("Missing Room", "pass-1234")
            .await,
        Err(ClientError::ServerNotFound(_))
    ));

    *mock.state.private_mode.lock().await = PrivateMode::ServerFull;
    assert!(matches!(
        client
            .join_private_server("Secret Drift", "pass-1234")
            .await,
        Err(ClientError::ServerFull { .. })
    ));

    *mock.state.private_mode.lock().await = PrivateMode::ProtocolMismatch;
    assert!(matches!(
        client
            .join_private_server("Secret Drift", "pass-1234")
            .await,
        Err(ClientError::ProtocolMismatch { .. })
    ));

    *mock.state.private_mode.lock().await = PrivateMode::RateLimited;
    assert!(matches!(
        client
            .join_private_server("Secret Drift", "pass-1234")
            .await,
        Err(ClientError::RateLimited {
            retry_after_secs: 15,
            ..
        })
    ));

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn host_register_heartbeat_cycle_and_clean_deregister() -> TestResult {
    let mock = MockWorker::start().await?;
    let client = WorkerClient::new(&WorkerClientConfig::local_test(&mock.url))?;
    let req = RegisterServerRequest {
        name: "My Community Lobby".to_owned(),
        visibility: ServerVisibility::Public,
        max_players: DEFAULT_MAX_PLAYERS,
        password: None,
        endpoint: sample_endpoint(false),
        protocol_version: PROTOCOL_VERSION,
    };

    let hb = HostDirectoryHeartbeat::register_and_start(
        client,
        &req,
        Duration::from_millis(40),
        Arc::new(|| (3, ServerStatus::Online)),
    )
    .await?;
    assert_eq!(hb.server_id(), "srv_host_1");

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        mock.state.heartbeats.load(Ordering::Relaxed) >= 2,
        "expected at least 2 periodic heartbeats"
    );

    hb.shutdown().await;
    assert_eq!(mock.state.deregisters.load(Ordering::Relaxed), 1);

    mock.stop();
    Ok(())
}

#[tokio::test]
async fn public_directory_monitor_default_60s_and_manual_refresh() -> TestResult {
    assert_eq!(DEFAULT_DIRECTORY_REFRESH_INTERVAL, Duration::from_secs(60));
    assert_eq!(
        PublicDirectoryMonitorConfig::default().refresh_interval,
        Duration::from_secs(60)
    );

    let mock = MockWorker::start().await?;
    let client = WorkerClient::new(&WorkerClientConfig::local_test(&mock.url))?;
    let monitor = PublicDirectoryMonitor::start(
        client,
        None,
        PublicDirectoryMonitorConfig {
            enable_ping_probes: false,
            ..PublicDirectoryMonitorConfig::default()
        },
    );
    assert_eq!(monitor.refresh_interval(), Duration::from_secs(60));

    let mut rx = monitor.subscribe();
    tokio::time::timeout(Duration::from_secs(2), rx.changed()).await??;
    assert_eq!(rx.borrow().refresh_count, 1);
    assert_eq!(rx.borrow().servers.len(), 1);
    assert!(rx.borrow().last_error.is_none());

    // Manual refresh fires immediately without waiting 60s.
    monitor.trigger_refresh();
    tokio::time::timeout(Duration::from_secs(2), rx.changed()).await??;
    assert_eq!(rx.borrow().refresh_count, 2);
    assert_eq!(mock.state.public_fetches.load(Ordering::Relaxed), 2);

    monitor.shutdown().await;
    mock.stop();
    Ok(())
}

#[test]
fn worker_client_enforces_https_for_non_loopback_hosts() {
    let insecure_remote = WorkerClient::new(&WorkerClientConfig::https("http://api.example.com"));
    assert!(matches!(
        insecure_remote,
        Err(ClientError::InvalidConfig(_))
    ));

    let insecure_even_with_flag =
        WorkerClient::new(&WorkerClientConfig::local_test("http://api.example.com"));
    assert!(matches!(
        insecure_even_with_flag,
        Err(ClientError::InvalidConfig(_))
    ));

    let https_ok = WorkerClient::new(&WorkerClientConfig::https("https://api.example.com/"));
    assert!(https_ok.is_ok());
    if let Ok(client) = https_ok {
        assert_eq!(client.base_url(), "https://api.example.com");
    }

    let loopback_ok = WorkerClient::new(&WorkerClientConfig::local_test("http://127.0.0.1:8787"));
    assert!(loopback_ok.is_ok());
}
