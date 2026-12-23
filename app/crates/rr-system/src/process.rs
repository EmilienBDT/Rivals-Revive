//! Fast running-process inspection backed by Win32 `CreateToolhelp32Snapshot`
//! (`~2 ms`, no `tasklist.exe` subprocess or console flash).

use crate::error::SystemError;

/// Primary 64-bit game executable name.
pub const GAME_IMAGE_X64: &str = "NFS14.exe";
/// Fallback 32-bit game executable name.
pub const GAME_IMAGE_X86: &str = "NFS14_x86.exe";
/// EA App desktop client executable name.
pub const EA_APP_IMAGE: &str = "EADesktop.exe";
/// Steam desktop client executable name.
pub const STEAM_IMAGE: &str = "steam.exe";

/// Minimal snapshot record for one running OS process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// OS process identifier.
    pub pid: u32,
    /// Process executable image name (e.g. `NFS14.exe`).
    pub image_name: String,
}

/// Summary of the three processes relevant to launching Need for Speed Rivals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessMonitorStatus {
    /// `true` if `NFS14.exe` or `NFS14_x86.exe` is running.
    pub game_running: bool,
    /// `true` if `EADesktop.exe` is running.
    pub ea_app_running: bool,
    /// `true` if `steam.exe` is running.
    pub steam_running: bool,
    /// PIDs matching `NFS14.exe` / `NFS14_x86.exe`.
    pub game_pids: Vec<u32>,
    /// PIDs matching `EADesktop.exe`.
    pub ea_app_pids: Vec<u32>,
    /// PIDs matching `steam.exe`.
    pub steam_pids: Vec<u32>,
}

/// Classifies a slice of running processes into game, EA App, and Steam status flags.
#[must_use]
pub fn classify_processes(processes: &[ProcessInfo]) -> ProcessMonitorStatus {
    let mut status = ProcessMonitorStatus::default();
    for proc_info in processes {
        let name = proc_info.image_name.as_str();
        if name.eq_ignore_ascii_case(GAME_IMAGE_X64) || name.eq_ignore_ascii_case(GAME_IMAGE_X86) {
            status.game_running = true;
            status.game_pids.push(proc_info.pid);
        } else if name.eq_ignore_ascii_case(EA_APP_IMAGE) {
            status.ea_app_running = true;
            status.ea_app_pids.push(proc_info.pid);
        } else if name.eq_ignore_ascii_case(STEAM_IMAGE) {
            status.steam_running = true;
            status.steam_pids.push(proc_info.pid);
        }
    }
    status
}

/// Takes a fast snapshot of running OS processes.
///
/// # Errors
///
/// Returns [`SystemError::ProcessSnapshot`] if the Win32 snapshot API fails.
pub fn snapshot_running_processes() -> Result<Vec<ProcessInfo>, SystemError> {
    #[cfg(windows)]
    {
        win_toolhelp::snapshot()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Snapshots running processes and returns the classified status of game, EA App, and Steam.
///
/// # Errors
///
/// Returns [`SystemError::ProcessSnapshot`] if the Win32 snapshot API fails.
pub fn inspect_running_processes() -> Result<ProcessMonitorStatus, SystemError> {
    let procs = snapshot_running_processes()?;
    Ok(classify_processes(&procs))
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_toolhelp {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    use super::ProcessInfo;
    use crate::error::SystemError;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Paired strictly with a valid handle returned by CreateToolhelp32Snapshot.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub fn snapshot() -> Result<Vec<ProcessInfo>, SystemError> {
        // SAFETY: Standard Win32 snapshot call requesting process entries (`pid = 0`).
        let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|err| SystemError::ProcessSnapshot(err.to_string()))?;
        let guard = HandleGuard(handle);

        let size = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).map_err(|_| {
            SystemError::ProcessSnapshot("PROCESSENTRY32W size overflow".to_owned())
        })?;
        let mut entry = PROCESSENTRY32W {
            dwSize: size,
            ..Default::default()
        };

        let mut processes = Vec::new();
        // SAFETY: `guard.0` is a valid snapshot handle and `entry.dwSize` is initialized.
        let mut has_entry = unsafe { Process32FirstW(guard.0, &raw mut entry) }.is_ok();
        while has_entry {
            let nul_pos = entry
                .szExeFile
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(entry.szExeFile.len());
            let image_name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
            if !image_name.is_empty() {
                processes.push(ProcessInfo {
                    pid: entry.th32ProcessID,
                    image_name,
                });
            }
            // SAFETY: Continuing iteration over the same valid snapshot handle.
            has_entry = unsafe { Process32NextW(guard.0, &raw mut entry) }.is_ok();
        }
        Ok(processes)
    }
}
