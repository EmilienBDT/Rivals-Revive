//! Native Windows 10/11 desktop entrypoint for Rivals Revive (`iced`).

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]
#![deny(unsafe_code)]

use rr_core::{AppPaths, LoggingConfig, init_logging};
use rr_system::{InstanceAcquisition, SingleInstanceGuard, cleanup_previous_update_backup};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let guard = match SingleInstanceGuard::acquire() {
        Ok(InstanceAcquisition::Primary(guard)) => guard,
        Ok(InstanceAcquisition::AlreadyRunning { .. }) => return Ok(()),
        Err(err) => {
            eprintln!("single-instance initialization warning: {err}");
            return Err(Box::new(err));
        }
    };

    if let Ok(exe_path) = std::env::current_exe() {
        let _ = cleanup_previous_update_backup(&exe_path);
    }

    let paths = AppPaths::resolve()?;
    paths.ensure_dirs()?;
    let logging = init_logging(&paths, LoggingConfig::default())?;
    rr_app::events::install_logging_handle(logging);

    rr_app::events::start_wakeup_listener(guard);
    rr_app::run_desktop_app()?;
    rr_app::events::signal_shutdown();
    rr_app::tray::clear_local_tray();
    Ok(())
}
