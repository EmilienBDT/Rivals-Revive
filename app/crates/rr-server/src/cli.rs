//! Headless CLI parser for the standalone `rr-server` binary (flags + environment
//! variables; secrets are never accepted via command-line arguments).

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use rr_api_types::{DEFAULT_MAX_PLAYERS, validate_max_players, validate_server_name};
use rr_network::IrohNodeConfig;

use crate::error::ServerError;
use crate::ports::ServerPorts;
use crate::runtime::GameServerConfig;
use crate::worker_sync::{WorkerHeartbeatConfig, WorkerSyncMode};

/// Usage text displayed by `--help`.
pub const HEADLESS_USAGE: &str = "\
Usage: rr-server [OPTIONS]

Options:
  --headless                  Run in headless daemon mode (default for this binary)
  --relay-only                Suppress all direct IP transports (DERP relay only)
  --name <NAME>               Public display name (env: RR_SERVER_NAME)
  --id <OFF_ID>               Official server ID starting with 'off_' (env: RR_SERVER_ID)
  --max-players <0..=65535>   Max server players (0 = unlimited, default: 0, env: RR_MAX_PLAYERS)
  --bind-ip <IPV4>            Local listener bind IPv4 (default: 127.0.0.1, env: RR_BIND_IP)
  --data-dir <PATH>           Persistent data directory (env: RR_DATA_DIR)
  --worker-url <HTTPS_URL>    Cloudflare Worker origin URL (env: RR_WORKER_URL)
  --official-token-file <P>   Path to file holding OFFICIAL_HOST_TOKEN (chmod 600)
  -h, --help                  Show this help text and exit
  -V, --version               Show version information and exit

Secrets:
  Pass OFFICIAL_HOST_TOKEN via environment variable RR_OFFICIAL_HOST_TOKEN or
  --official-token-file. Passing secrets directly as CLI flags is intentionally unsupported.
";

/// Parsed command-line action for the headless binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Print [`HEADLESS_USAGE`] and exit `0`.
    Help,
    /// Print [`crate::banner`] and exit `0`.
    Version,
    /// Start the headless server with the validated arguments.
    Run(HeadlessCliArgs),
}

/// Validated configuration parsed from CLI flags and environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessCliArgs {
    /// When `true`, forces `iroh` into strict `--relay-only` mode (no direct IP exposed).
    pub relay_only: bool,
    /// Official server ID (`off_<slug>`).
    pub server_id: String,
    /// Public display name.
    pub server_name: String,
    /// Maximum server players (`0` = unlimited across sessions; `6` max per session).
    pub max_players: u16,
    /// Local listener bind IPv4 (defaults to `127.0.0.1`).
    pub bind_ip: Ipv4Addr,
    /// Optional custom data root directory.
    pub data_dir: Option<PathBuf>,
    /// Optional Cloudflare Worker base URL.
    pub worker_url: Option<String>,
    /// Optional path to a `0600` file containing the official node bearer token.
    pub official_token_file: Option<PathBuf>,
    /// Optional official bearer token loaded from `RR_OFFICIAL_HOST_TOKEN`.
    pub official_token_env: Option<String>,
}

impl HeadlessCliArgs {
    /// Parses CLI arguments and environment lookups without mutating global state.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] on unknown flags, missing values,
    /// or validation failures.
    pub fn parse_from<I, S, E>(args: I, env_lookup: E) -> Result<CliAction, ServerError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
        E: Fn(&str) -> Option<String>,
    {
        let mut relay_only = parse_bool_env(env_lookup("RR_RELAY_ONLY").as_deref());
        let mut server_id =
            env_lookup("RR_SERVER_ID").unwrap_or_else(|| "off_default_01".to_owned());
        let mut server_name =
            env_lookup("RR_SERVER_NAME").unwrap_or_else(|| "Rivals Revive Official".to_owned());
        let mut max_players = env_lookup("RR_MAX_PLAYERS")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(DEFAULT_MAX_PLAYERS);
        let mut bind_ip = env_lookup("RR_BIND_IP")
            .and_then(|v| v.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::LOCALHOST);
        let mut data_dir = env_lookup("RR_DATA_DIR").map(PathBuf::from);
        let mut worker_url = env_lookup("RR_WORKER_URL").filter(|v| !v.trim().is_empty());
        let mut official_token_file = None;
        let official_token_env =
            env_lookup("RR_OFFICIAL_HOST_TOKEN").filter(|v| !v.trim().is_empty());

        let mut iter = args.into_iter().map(Into::into);
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(CliAction::Help),
                "-V" | "--version" => return Ok(CliAction::Version),
                "--headless" => {}
                "--relay-only" => relay_only = true,
                "--name" => server_name = next_value(&mut iter, "--name")?,
                "--id" => server_id = next_value(&mut iter, "--id")?,
                "--max-players" => {
                    let raw = next_value(&mut iter, "--max-players")?;
                    max_players = raw.parse::<u16>().map_err(|_| {
                        ServerError::InvalidConfig(format!("invalid --max-players value: {raw}"))
                    })?;
                }
                "--bind-ip" => {
                    let raw = next_value(&mut iter, "--bind-ip")?;
                    bind_ip = raw.parse::<Ipv4Addr>().map_err(|_| {
                        ServerError::InvalidConfig(format!("invalid --bind-ip value: {raw}"))
                    })?;
                }
                "--data-dir" => {
                    data_dir = Some(PathBuf::from(next_value(&mut iter, "--data-dir")?));
                }
                "--worker-url" => worker_url = Some(next_value(&mut iter, "--worker-url")?),
                "--official-token-file" => {
                    official_token_file = Some(PathBuf::from(next_value(
                        &mut iter,
                        "--official-token-file",
                    )?));
                }
                other => {
                    return Err(ServerError::InvalidConfig(format!(
                        "unknown CLI argument: {other}"
                    )));
                }
            }
        }

        validate_server_name(&server_name)
            .map_err(|err| ServerError::InvalidConfig(err.to_string()))?;
        validate_max_players(max_players)
            .map_err(|err| ServerError::InvalidConfig(err.to_string()))?;
        if !server_id.starts_with("off_") || server_id.len() < 5 {
            return Err(ServerError::InvalidConfig(
                "--id must start with 'off_' and contain at least 5 characters".to_owned(),
            ));
        }

        Ok(CliAction::Run(Self {
            relay_only,
            server_id,
            server_name,
            max_players,
            bind_ip,
            data_dir,
            worker_url,
            official_token_file,
            official_token_env,
        }))
    }

    /// Converts validated CLI flags into a runnable [`GameServerConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidConfig`] if `--official-token-file` cannot be read
    /// or if Worker sync is requested without `--relay-only` or a token.
    pub fn into_server_config(self) -> Result<GameServerConfig, ServerError> {
        let token = self.load_official_token()?;
        let worker_sync = match (self.worker_url, token) {
            (Some(url), Some(official_token)) => {
                if !self.relay_only {
                    return Err(ServerError::InvalidConfig(
                        "official Worker registration requires --relay-only".to_owned(),
                    ));
                }
                Some(WorkerHeartbeatConfig::new(
                    url,
                    WorkerSyncMode::Official {
                        server_id: self.server_id,
                        server_name: self.server_name.clone(),
                        max_players: self.max_players,
                        official_token,
                    },
                ))
            }
            (Some(_), None) => {
                return Err(ServerError::InvalidConfig(
                    "missing official token (set RR_OFFICIAL_HOST_TOKEN or --official-token-file)"
                        .to_owned(),
                ));
            }
            (None, _) => None,
        };

        let iroh_config = if self.relay_only {
            IrohNodeConfig::relay_only()
        } else {
            IrohNodeConfig::default()
        };

        Ok(GameServerConfig {
            server_name: self.server_name,
            max_players: self.max_players,
            bind_ip: self.bind_ip,
            ports: ServerPorts::default(),
            data_root: self.data_dir,
            iroh_config,
            worker_sync,
            wait_for_iroh_online: self.relay_only,
            check_ports_before_bind: true,
            host_gameplay_udp: None,
            ..GameServerConfig::default()
        })
    }

    fn load_official_token(&self) -> Result<Option<String>, ServerError> {
        if let Some(path) = &self.official_token_file {
            let content = fs::read_to_string(path).map_err(|err| {
                ServerError::InvalidConfig(format!(
                    "failed to read --official-token-file {}: {err}",
                    path.display()
                ))
            })?;
            let trimmed = content.trim().to_owned();
            if trimmed.is_empty() {
                return Err(ServerError::InvalidConfig(
                    "--official-token-file is empty".to_owned(),
                ));
            }
            return Ok(Some(trimmed));
        }
        Ok(self.official_token_env.clone())
    }
}

fn next_value<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, ServerError> {
    iter.next()
        .ok_or_else(|| ServerError::InvalidConfig(format!("missing value for {flag}")))
}

fn parse_bool_env(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}
