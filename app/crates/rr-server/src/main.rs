//! Headless `rr-server` binary (target: Linux official public server).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use rr_core::{AppPaths, LoggingConfig, init_logging};
use rr_server::{CliAction, GameServerHandle, HEADLESS_USAGE, HeadlessCliArgs};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match HeadlessCliArgs::parse_from(args, |k| std::env::var(k).ok()) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("error: {}", err.user_summary());
            return ExitCode::FAILURE;
        }
    };

    let cli = match parsed {
        CliAction::Help => {
            print!("{HEADLESS_USAGE}");
            return ExitCode::SUCCESS;
        }
        CliAction::Version => {
            println!("{}", rr_server::banner());
            return ExitCode::SUCCESS;
        }
        CliAction::Run(cli) => cli,
    };

    let config = match cli.into_server_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {}", err.user_summary());
            return ExitCode::FAILURE;
        }
    };

    let paths = match config.data_root.as_ref() {
        Some(root) => AppPaths::from_root(root.clone()),
        None => match AppPaths::resolve() {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: failed to detect data paths: {err}");
                return ExitCode::FAILURE;
            }
        },
    };
    let _log_guard = init_logging(&paths, LoggingConfig::default()).ok();

    let server = match GameServerHandle::start(config).await {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("startup failed: {}", err.user_summary());
            tracing::error!(error = %err, "headless server failed to start");
            return ExitCode::FAILURE;
        }
    };

    let info = server.endpoint_info();
    tracing::info!(
        endpoint_id = %info.endpoint_id,
        relay_only = info.relay_only,
        alpn = %info.alpn,
        "headless server ready"
    );
    println!(
        "{} running (endpoint_id={}, relay_only={})",
        rr_server::banner(),
        info.endpoint_id,
        info.relay_only
    );

    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received; stopping server cleanly");
    server.shutdown().await;
    ExitCode::SUCCESS
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        if let Some(ref mut term) = sigterm {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
