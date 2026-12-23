//! Game launch planning and execution via EA App (`origin2://game/launch`),
//! Steam fallback, or direct executable, with validated advanced arguments.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::discovery::STEAM_APP_ID;
use crate::error::SystemError;

/// Default EA offer ID for the Need for Speed Rivals PC base game.
pub const DEFAULT_BASE_OFFER_ID: &str = "1004776";
/// EA App launch URI prefix.
pub const EA_URI_SCHEME: &str = "origin2://game/launch";
/// Minimum accepted custom simulation FPS cap.
pub const MIN_FPS_CAP: u16 = 30;
/// Maximum accepted custom simulation FPS cap.
pub const MAX_FPS_CAP: u16 = 240;
/// Maximum length accepted for custom command-line arguments.
pub const MAX_CUSTOM_ARGS_LEN: usize = 1024;

/// User-configurable game launch options (EA App advanced args & FPS cap).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GameLaunchOptions {
    /// Optional EA offer ID override (defaults to [`DEFAULT_BASE_OFFER_ID`]).
    pub offer_id: Option<String>,
    /// Optional Frostbite simulation FPS cap (`30..=240`).
    pub fps_cap: Option<u16>,
    /// Raw custom launch arguments (parsed and validated against control/injection chars).
    pub custom_args: String,
    /// Allows falling back to `steam://rungameid/1262600` when EA App is unavailable.
    pub allow_steam_fallback: bool,
    /// Launches `NFS14.exe` directly instead of routing through EA App URI (advanced).
    pub prefer_direct_exe: bool,
}

/// Live preconditions checked before starting Need for Speed Rivals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct LaunchPreflight {
    /// `true` when connected to a Rivals Revive server (local host or remote via `iroh`).
    pub server_connected: bool,
    /// `true` when `hosts` cleanly redirects `gosredirector.ea.com` to `127.0.0.1`.
    pub hosts_redirect_active: bool,
    /// `true` when `EADesktop.exe` is currently running.
    pub ea_app_running: bool,
    /// `true` when `NFS14.exe` / `NFS14_x86.exe` is already running.
    pub game_already_running: bool,
}

/// Validated launch command plan ready to execute via [`execute_launch_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchCommandPlan {
    /// Game is already running; no duplicate launch needed.
    AlreadyRunning,
    /// Preferred launch path through EA App (`origin2://game/launch?offerIds=...`).
    EaAppUri {
        /// Fully formed validated EA launch URI.
        uri: String,
        /// Target offer ID.
        offer_id: String,
        /// Validated command-line parameters passed to the game.
        effective_args: Vec<String>,
    },
    /// Advanced direct launch of `NFS14.exe`.
    DirectExecutable {
        /// Full path to `NFS14.exe`.
        exe: PathBuf,
        /// Validated command-line arguments.
        args: Vec<String>,
    },
    /// Optional Steam URI fallback (`steam://rungameid/1262600`).
    SteamUri {
        /// Fully formed Steam launch URI.
        uri: String,
    },
}

/// Splits a raw argument string respecting double quotes and rejects dangerous control bytes.
///
/// # Errors
///
/// Returns [`SystemError::LaunchPrecondition`] on length overflow, control chars, or
/// unterminated quotes.
pub fn parse_and_validate_args(raw: &str) -> Result<Vec<String>, SystemError> {
    if raw.len() > MAX_CUSTOM_ARGS_LEN {
        return Err(SystemError::LaunchPrecondition(format!(
            "custom launch arguments exceed {MAX_CUSTOM_ARGS_LEN} characters"
        )));
    }
    if raw.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
        return Err(SystemError::LaunchPrecondition(
            "custom launch arguments must not contain newlines or control characters".to_owned(),
        ));
    }

    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut token_started = false;

    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                token_started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if token_started {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            c => {
                current.push(c);
                token_started = true;
            }
        }
    }

    if in_quotes {
        return Err(SystemError::LaunchPrecondition(
            "custom launch arguments contain an unterminated double quote".to_owned(),
        ));
    }
    if token_started {
        args.push(current);
    }
    Ok(args)
}

/// Combines validated `fps_cap` flags and `custom_args` into the final argument vector.
///
/// # Errors
///
/// Returns [`SystemError::LaunchPrecondition`] if `fps_cap` is out of range or `custom_args`
/// fails validation.
pub fn build_effective_args(options: &GameLaunchOptions) -> Result<Vec<String>, SystemError> {
    let mut args = Vec::new();
    if let Some(fps) = options.fps_cap {
        if !(MIN_FPS_CAP..=MAX_FPS_CAP).contains(&fps) {
            return Err(SystemError::LaunchPrecondition(format!(
                "FPS cap ({fps}) must be between {MIN_FPS_CAP} and {MAX_FPS_CAP}"
            )));
        }
        args.push("-GameTime.MaxSimFps".to_owned());
        args.push(fps.to_string());
        args.push("-GameTime.ForceSimRate".to_owned());
        args.push(format!("{fps}+"));
    }
    args.extend(parse_and_validate_args(&options.custom_args)?);
    Ok(args)
}

/// Percent-encodes a URI query value according to RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode_query_value(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// Builds a validated `origin2://game/launch?offerIds=...` URI (with optional encoded `cmdParams`).
///
/// # Errors
///
/// Returns [`SystemError::LaunchPrecondition`] if `offer_id` is empty or contains invalid characters.
pub fn build_ea_launch_uri(offer_id: &str, args: &[String]) -> Result<String, SystemError> {
    let trimmed = offer_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SystemError::LaunchPrecondition(
            "EA offer ID must be 1..=64 ASCII alphanumeric, '.', '_', or '-' characters".to_owned(),
        ));
    }

    let mut uri = format!("{EA_URI_SCHEME}?offerIds={trimmed}");
    if !args.is_empty() {
        let joined = args
            .iter()
            .map(|a| {
                if a.contains(' ') {
                    format!("\"{a}\"")
                } else {
                    a.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        uri.push_str("&cmdParams=");
        uri.push_str(&percent_encode_query_value(&joined));
    }
    Ok(uri)
}

/// Validates preconditions and produces a concrete [`LaunchCommandPlan`].
///
/// # Errors
///
/// Returns [`SystemError::LaunchPrecondition`] if the server/hosts bridge is not ready,
/// no launch method is available, or options are invalid.
pub fn plan_game_launch(
    preflight: &LaunchPreflight,
    options: &GameLaunchOptions,
    game_exe: Option<&Path>,
    ea_app_available: bool,
) -> Result<LaunchCommandPlan, SystemError> {
    if preflight.game_already_running {
        return Ok(LaunchCommandPlan::AlreadyRunning);
    }
    if !preflight.server_connected {
        return Err(SystemError::LaunchPrecondition(
            "Connect to a server or start hosting before launching the game.".to_owned(),
        ));
    }
    if !preflight.hosts_redirect_active {
        return Err(SystemError::LaunchPrecondition(
            "Local hosts redirection is not active yet. Enable redirection before launching the game."
                .to_owned(),
        ));
    }

    let effective_args = build_effective_args(options)?;

    if options.prefer_direct_exe {
        let Some(exe) = game_exe else {
            return Err(SystemError::LaunchPrecondition(
                "NFS14.exe was not found on this machine.".to_owned(),
            ));
        };
        return Ok(LaunchCommandPlan::DirectExecutable {
            exe: exe.to_path_buf(),
            args: effective_args,
        });
    }

    if ea_app_available {
        let offer_id = options
            .offer_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_BASE_OFFER_ID)
            .to_owned();
        let uri = build_ea_launch_uri(&offer_id, &effective_args)?;
        return Ok(LaunchCommandPlan::EaAppUri {
            uri,
            offer_id,
            effective_args,
        });
    }

    if options.allow_steam_fallback {
        return Ok(LaunchCommandPlan::SteamUri {
            uri: format!("steam://rungameid/{STEAM_APP_ID}"),
        });
    }

    Err(SystemError::LaunchPrecondition(
        "EA App was not found. Install/start EA App or enable advanced launch options.".to_owned(),
    ))
}

/// Executes a validated [`LaunchCommandPlan`] without invoking a shell interpreter.
///
/// # Errors
///
/// Returns [`SystemError::LaunchFailed`] or [`SystemError::UnsupportedPlatform`] on failure.
pub fn execute_launch_plan(plan: &LaunchCommandPlan) -> Result<(), SystemError> {
    match plan {
        LaunchCommandPlan::AlreadyRunning => Ok(()),
        LaunchCommandPlan::DirectExecutable { exe, args } => {
            let mut cmd = Command::new(exe);
            if let Some(parent) = exe.parent() {
                cmd.current_dir(parent);
            }
            cmd.args(args)
                .spawn()
                .map_err(|err| SystemError::LaunchFailed(format!("spawn failed: {err}")))?;
            Ok(())
        }
        LaunchCommandPlan::EaAppUri { uri, .. } | LaunchCommandPlan::SteamUri { uri } => {
            open_shell_uri(uri)
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn open_shell_uri(uri: &str) -> Result<(), SystemError> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    let verb_w: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
    let uri_w: Vec<u16> = uri.encode_utf16().chain(std::iter::once(0)).collect();

    // SAFETY: Standard ShellExecuteW call opening a validated URI scheme (`origin2://` / `steam://`).
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(uri_w.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    if (result.0 as usize) <= 32 {
        return Err(SystemError::LaunchFailed(format!(
            "Windows failed to open URI handler (code {})",
            result.0 as usize
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn open_shell_uri(_uri: &str) -> Result<(), SystemError> {
    Err(SystemError::UnsupportedPlatform(
        "URI launching via EA App or Steam is only supported on Windows".to_owned(),
    ))
}
