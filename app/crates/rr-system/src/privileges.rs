//! Process privilege detection handling standard users, UAC split-token
//! administrators, elevated administrators, and the Windows Built-in
//! Administrator account (`RID 500`).

use std::path::Path;

use crate::error::SystemError;

/// Well-known Windows RID for the Built-in Administrator account (`S-1-5-21-...-500`).
pub const DOMAIN_USER_RID_ADMIN: u32 = 500;

/// Effective privilege tier of the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeLevel {
    /// Standard non-administrator user account.
    StandardUser,
    /// Member of Administrators running under a filtered UAC split token.
    UnelevatedAdmin,
    /// Member of Administrators running with an elevated full token.
    ElevatedAdmin,
    /// Windows Built-in Administrator account (`RID 500`), where UAC elevation prompts
    /// are typically bypassed or broken for updater/launcher workflows.
    BuiltInAdministrator,
}

/// Complete privilege posture derived from the process access token.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivilegeStatus {
    /// Classified privilege tier.
    pub level: PrivilegeLevel,
    /// `true` when the token is currently elevated.
    pub is_elevated: bool,
    /// `true` when running as the Built-in Administrator (`RID 500`).
    pub is_builtin_administrator: bool,
    /// `true` when system modifications (`hosts`, Defender Firewall) can proceed directly.
    pub can_modify_system_files: bool,
    /// `true` when the app should request UAC elevation before modifying system resources.
    pub needs_uac_elevation: bool,
}

/// Pure classifier turning raw Win32 token flags into a [`PrivilegeStatus`].
#[must_use]
pub const fn classify_privilege_signals(
    is_elevated: bool,
    is_builtin_rid_500: bool,
    is_split_limited: bool,
) -> PrivilegeStatus {
    if is_builtin_rid_500 {
        return PrivilegeStatus {
            level: PrivilegeLevel::BuiltInAdministrator,
            is_elevated: true,
            is_builtin_administrator: true,
            can_modify_system_files: true,
            needs_uac_elevation: false,
        };
    }
    if is_elevated {
        return PrivilegeStatus {
            level: PrivilegeLevel::ElevatedAdmin,
            is_elevated: true,
            is_builtin_administrator: false,
            can_modify_system_files: true,
            needs_uac_elevation: false,
        };
    }
    if is_split_limited {
        return PrivilegeStatus {
            level: PrivilegeLevel::UnelevatedAdmin,
            is_elevated: false,
            is_builtin_administrator: false,
            can_modify_system_files: false,
            needs_uac_elevation: true,
        };
    }
    PrivilegeStatus {
        level: PrivilegeLevel::StandardUser,
        is_elevated: false,
        is_builtin_administrator: false,
        can_modify_system_files: false,
        needs_uac_elevation: true,
    }
}

/// Queries the current process token and returns its [`PrivilegeStatus`].
///
/// # Errors
///
/// Returns [`SystemError::PrivilegeCheck`] if opening or querying the process token fails.
pub fn detect_privilege_status() -> Result<PrivilegeStatus, SystemError> {
    #[cfg(windows)]
    {
        win_priv::detect()
    }
    #[cfg(not(windows))]
    {
        Ok(classify_privilege_signals(false, false, false))
    }
}

/// Relaunches `exe` with UAC elevation (`"runas"`) only when needed.
/// Returns `Ok(false)` if the process can already modify system resources
/// (including Built-in Administrator `RID 500`, avoiding broken UAC loops).
///
/// # Errors
///
/// Returns [`SystemError::PrivilegeCheck`], [`SystemError::LaunchFailed`], or
/// [`SystemError::UnsupportedPlatform`] on failure.
pub fn relaunch_elevated(exe: &Path, args: &[&str]) -> Result<bool, SystemError> {
    let status = detect_privilege_status()?;
    if status.can_modify_system_files {
        return Ok(false);
    }

    #[cfg(windows)]
    {
        win_priv::runas(exe, args)?;
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, args);
        Err(SystemError::UnsupportedPlatform(
            "UAC elevation is only available on Windows".to_owned(),
        ))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_priv {
    use std::path::Path;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_ELEVATION,
        TOKEN_ELEVATION_TYPE, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenElevationType,
        TokenElevationTypeLimited, TokenUser,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    use super::{DOMAIN_USER_RID_ADMIN, PrivilegeStatus, classify_privilege_signals};
    use crate::error::SystemError;

    struct TokenGuard(HANDLE);

    impl Drop for TokenGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Valid token handle opened via `OpenProcessToken`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub fn detect() -> Result<PrivilegeStatus, SystemError> {
        let mut token = HANDLE::default();
        // SAFETY: Opens the current process token for read-only querying.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) }.map_err(
            |err| SystemError::PrivilegeCheck(format!("OpenProcessToken failed: {err}")),
        )?;
        let guard = TokenGuard(token);

        let is_elevated = query_is_elevated(guard.0)?;
        let is_split_limited = query_is_split_limited(guard.0)?;
        let is_builtin_rid_500 = query_is_builtin_admin_sid(guard.0)?;

        Ok(classify_privilege_signals(
            is_elevated,
            is_builtin_rid_500,
            is_split_limited,
        ))
    }

    fn query_is_elevated(token: HANDLE) -> Result<bool, SystemError> {
        let mut elevation = TOKEN_ELEVATION::default();
        let mut return_len = 0u32;
        let buf_len = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>())
            .map_err(|_| SystemError::PrivilegeCheck("TOKEN_ELEVATION size overflow".to_owned()))?;
        // SAFETY: Valid token handle and properly sized output struct.
        unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some((&raw mut elevation).cast()),
                buf_len,
                &raw mut return_len,
            )
        }
        .map_err(|err| SystemError::PrivilegeCheck(format!("TokenElevation failed: {err}")))?;
        Ok(elevation.TokenIsElevated != 0)
    }

    fn query_is_split_limited(token: HANDLE) -> Result<bool, SystemError> {
        let mut elev_type = TOKEN_ELEVATION_TYPE::default();
        let mut return_len = 0u32;
        let buf_len = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION_TYPE>()).map_err(|_| {
            SystemError::PrivilegeCheck("TOKEN_ELEVATION_TYPE size overflow".to_owned())
        })?;
        // SAFETY: Valid token handle and properly sized output enum.
        let res = unsafe {
            GetTokenInformation(
                token,
                TokenElevationType,
                Some((&raw mut elev_type).cast()),
                buf_len,
                &raw mut return_len,
            )
        };
        if res.is_err() {
            return Ok(false);
        }
        Ok(elev_type == TokenElevationTypeLimited)
    }

    fn query_is_builtin_admin_sid(token: HANDLE) -> Result<bool, SystemError> {
        let mut needed = 0u32;
        // SAFETY: First call probes required buffer size.
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &raw mut needed) };
        if needed == 0 {
            return Ok(false);
        }
        let len = usize::try_from(needed)
            .map_err(|_| SystemError::PrivilegeCheck("TokenUser size overflow".to_owned()))?;
        let mut buf = vec![0u64; len.div_ceil(8)];
        let mut actual = 0u32;
        // SAFETY: `buf` is 8-byte aligned and holds at least `needed` bytes.
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed,
                &raw mut actual,
            )
        }
        .map_err(|err| SystemError::PrivilegeCheck(format!("TokenUser failed: {err}")))?;

        // SAFETY: `TokenUser` places a valid `TOKEN_USER` structure at offset 0.
        let token_user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
        let sid = token_user.User.Sid;
        // SAFETY: `sid` points to a valid Windows SID inside `buf`.
        let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
        if count_ptr.is_null() {
            return Ok(false);
        }
        // SAFETY: `count_ptr` is non-null and points into the SID inside `buf`.
        let count = unsafe { *count_ptr };
        if count == 0 {
            return Ok(false);
        }
        let last_idx = u32::from(count - 1);
        // SAFETY: `last_idx < count` is guaranteed by the guard above.
        let rid_ptr = unsafe { GetSidSubAuthority(sid, last_idx) };
        if rid_ptr.is_null() {
            return Ok(false);
        }
        // SAFETY: `rid_ptr` is valid and points to the final RID sub-authority.
        let rid = unsafe { *rid_ptr };
        Ok(rid == DOMAIN_USER_RID_ADMIN)
    }

    pub fn runas(exe: &Path, args: &[&str]) -> Result<(), SystemError> {
        let verb_w: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
        let exe_w: Vec<u16> = exe
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let params = args
            .iter()
            .map(|a| {
                if a.contains(' ') {
                    format!("\"{a}\"")
                } else {
                    (*a).to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: Standard ShellExecuteW UAC elevation call.
        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb_w.as_ptr()),
                PCWSTR(exe_w.as_ptr()),
                if params.is_empty() {
                    PCWSTR::null()
                } else {
                    PCWSTR(params_w.as_ptr())
                },
                None,
                SW_SHOWNORMAL,
            )
        };
        if (result.0 as usize) <= 32 {
            return Err(SystemError::LaunchFailed(format!(
                "UAC relaunch declined or failed (code {})",
                result.0 as usize
            )));
        }
        Ok(())
    }
}
