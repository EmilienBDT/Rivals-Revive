//! Restrictive filesystem permissions (NTFS ACLs on Windows, POSIX `0700`/`0600` on Linux).

use std::path::Path;

use crate::error::CoreError;

/// Restricts access on `path` exclusively to the current user account.
///
/// - On Windows: removes inherited ACEs and grants full control only to the current user's SID
///   via `icacls` (100% locale-independent because SIDs are never localized).
/// - On Unix (Ubuntu 24): applies mode `0o700` on directories and `0o600` on files.
///
/// # Errors
/// Returns [`CoreError::AclFailed`] if the OS command or permission change fails.
pub fn restrict_path_to_current_user(path: &Path) -> Result<(), CoreError> {
    restrict_impl(path)
}

#[cfg(windows)]
fn restrict_impl(path: &Path) -> Result<(), CoreError> {
    use std::os::windows::process::CommandExt as _;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let whoami = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| CoreError::AclFailed(format!("failed to run whoami: {err}")))?;
    if !whoami.status.success() {
        return Err(CoreError::AclFailed(
            "whoami exited with non-zero status".to_string(),
        ));
    }

    let stdout = String::from_utf8_lossy(&whoami.stdout);
    let sid = parse_whoami_sid(&stdout)
        .ok_or_else(|| CoreError::AclFailed("could not parse current user SID".to_string()))?;

    let grant = if path.is_dir() {
        format!("*{sid}:(OI)(CI)F")
    } else {
        format!("*{sid}:F")
    };

    let output = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| CoreError::AclFailed(format!("failed to run icacls: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CoreError::AclFailed(format!(
            "icacls failed for '{}': {}",
            path.display(),
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn parse_whoami_sid(csv_line: &str) -> Option<String> {
    // Expected format: `"DOMAIN\user","S-1-5-21-..."`
    let line = csv_line.lines().find(|l| !l.trim().is_empty())?;
    let last_field = line.rsplit(',').next()?;
    let sid = last_field.trim().trim_matches('"');
    if sid.starts_with("S-1-")
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        Some(sid.to_string())
    } else {
        None
    }
}

#[cfg(not(windows))]
fn restrict_impl(path: &Path) -> Result<(), CoreError> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    let mode = if path.is_dir() { 0o700 } else { 0o600 };
    let perms = fs::Permissions::from_mode(mode);
    fs::set_permissions(path, perms)
        .map_err(|err| CoreError::AclFailed(format!("chmod {mode:o} failed: {err}")))
}
