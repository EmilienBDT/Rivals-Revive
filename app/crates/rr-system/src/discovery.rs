//! Installation and OS folder discovery for Need for Speed Rivals (`NFS14.exe`),
//! EA App (`EADesktop.exe`), Steam, and OneDrive-aware `Documents` resolution.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Preferred 64-bit game binary name.
pub const GAME_EXE_X64: &str = "NFS14.exe";
/// Fallback 32-bit game binary name.
pub const GAME_EXE_X86: &str = "NFS14_x86.exe";
/// Steam application identifier for Need for Speed Rivals.
pub const STEAM_APP_ID: u32 = 1_262_600;
/// Relative save directory under the user's real `Documents` folder.
pub const SAVE_RELATIVE_SUBDIR: &str = r"Ghost Games\Need for Speed(TM) Rivals\settings";

/// Discovered local installation paths and OS folders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationDiscovery {
    /// Root installation directory containing `NFS14.exe`, if found.
    pub game_dir: Option<PathBuf>,
    /// Full path to `NFS14.exe` (or `NFS14_x86.exe`), if found.
    pub game_exe: Option<PathBuf>,
    /// Full path to `EADesktop.exe`, if found.
    pub ea_app_exe: Option<PathBuf>,
    /// Full path to `steam.exe`, if found.
    pub steam_exe: Option<PathBuf>,
    /// Discovered Steam library root directories.
    pub steam_library_dirs: Vec<PathBuf>,
    /// Real OS `Documents` folder (Shell API resolved, OneDrive-aware).
    pub documents_dir: PathBuf,
    /// Need for Speed Rivals settings / career save directory.
    pub saves_dir: PathBuf,
    /// EA Desktop local data directory containing `user_*.ini`.
    pub ea_desktop_data_dir: PathBuf,
    /// EA Desktop logs directory containing `EADesktopVerbose.log` / `.bak`.
    pub ea_logs_dir: PathBuf,
}

impl InstallationDiscovery {
    /// Scans Windows Shell API, Registry (`64-bit` & `32-bit` views), Steam VDF
    /// libraries, and standard installation fallbacks (read-only).
    #[must_use]
    pub fn discover() -> Self {
        let documents_dir = resolve_documents_dir();
        let saves_dir = documents_dir
            .join("Ghost Games")
            .join("Need for Speed(TM) Rivals")
            .join("settings");
        let ea_desktop_data_dir = resolve_ea_desktop_data_dir();
        let ea_logs_dir = ea_desktop_data_dir.join("Logs");

        let steam_exe = discover_steam_exe();
        let steam_library_dirs = discover_steam_libraries(steam_exe.as_deref());
        let game_dir = discover_game_dir(&steam_library_dirs);
        let game_exe = game_dir.as_deref().and_then(resolve_game_exe);
        let ea_app_exe = discover_ea_app_exe();

        Self {
            game_dir,
            game_exe,
            ea_app_exe,
            steam_exe,
            steam_library_dirs,
            documents_dir,
            saves_dir,
            ea_desktop_data_dir,
            ea_logs_dir,
        }
    }
}

/// Returns `NFS14.exe` when present in `game_dir`, otherwise falls back to `NFS14_x86.exe`.
#[must_use]
pub fn resolve_game_exe(game_dir: &Path) -> Option<PathBuf> {
    let x64 = game_dir.join(GAME_EXE_X64);
    if x64.is_file() {
        return Some(x64);
    }
    let x86 = game_dir.join(GAME_EXE_X86);
    if x86.is_file() {
        return Some(x86);
    }
    None
}

/// Parses `"path"` entries from Steam's `libraryfolders.vdf`, unescaping `\\` and deduplicating.
#[must_use]
pub fn parse_steam_library_folders_vdf(content: &str) -> Vec<PathBuf> {
    let mut libs = Vec::new();
    for line in content.lines() {
        if let Some((key, value)) = parse_vdf_kv(line)
            && key.eq_ignore_ascii_case("path")
            && !value.is_empty()
        {
            let path = PathBuf::from(value);
            if !libs.iter().any(|existing: &PathBuf| existing == &path) {
                libs.push(path);
            }
        }
    }
    libs
}

/// Extracts the `"installdir"` field from a Steam `appmanifest_<appid>.acf` file.
#[must_use]
pub fn parse_steam_appmanifest_installdir(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some((key, value)) = parse_vdf_kv(line)
            && key.eq_ignore_ascii_case("installdir")
            && !value.is_empty()
        {
            return Some(value);
        }
    }
    None
}

/// Parses a quoted `"key" "value"` pair from Valve `KeyValues` / VDF text, unescaping `\\` and `\"`.
pub(crate) fn parse_vdf_kv(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('"')?;
    let (key, after_key) = parse_quoted_str(rest)?;
    let rest_val = after_key.trim_start().strip_prefix('"')?;
    let (val, _) = parse_quoted_str(rest_val)?;
    Some((key, val))
}

fn parse_quoted_str(input: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = input.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some((_, escaped)) = chars.next() {
                match escaped {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else {
                out.push('\\');
            }
        } else if ch == '"' {
            return Some((out, &input[idx + 1..]));
        } else {
            out.push(ch);
        }
    }
    None
}

/// Resolves the user's real OS `Documents` folder (handling `OneDrive` redirection on Windows).
#[must_use]
pub fn resolve_documents_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(dir) = win_shell_reg::known_documents_dir() {
        return dir;
    }
    if let Some(profile) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) {
        return PathBuf::from(profile).join("Documents");
    }
    PathBuf::from("Documents")
}

fn resolve_ea_desktop_data_dir() -> PathBuf {
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local)
            .join("Electronic Arts")
            .join("EA Desktop");
    }
    if let Some(home) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) {
        return PathBuf::from(home)
            .join("AppData")
            .join("Local")
            .join("Electronic Arts")
            .join("EA Desktop");
    }
    PathBuf::from("EA Desktop")
}

fn discover_game_dir(steam_libs: &[PathBuf]) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(dir) = win_shell_reg::read_hklm_string(
            r"SOFTWARE\EA Games\Need for Speed(TM) Rivals",
            "Install Dir",
        ) {
            let path = PathBuf::from(dir);
            if resolve_game_exe(&path).is_some() {
                return Some(path);
            }
        }
    }

    for lib in steam_libs {
        let manifest = lib
            .join("steamapps")
            .join(format!("appmanifest_{STEAM_APP_ID}.acf"));
        if let Ok(text) = fs::read_to_string(&manifest)
            && let Some(install_dir) = parse_steam_appmanifest_installdir(&text)
        {
            let candidate = lib.join("steamapps").join("common").join(install_dir);
            if resolve_game_exe(&candidate).is_some() {
                return Some(candidate);
            }
        }
    }

    for fallback in [
        r"C:\Program Files\EA Games\Need for Speed(TM) Rivals",
        r"C:\Program Files (x86)\Origin Games\Need for Speed(TM) Rivals",
        r"C:\Program Files (x86)\Steam\steamapps\common\Need for Speed Rivals",
    ] {
        let path = PathBuf::from(fallback);
        if resolve_game_exe(&path).is_some() {
            return Some(path);
        }
    }
    None
}

fn discover_ea_app_exe() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for (subkey, value) in [
            (r"SOFTWARE\Electronic Arts\EA Desktop", "DesktopAppPath"),
            (r"SOFTWARE\Electronic Arts\EA Desktop", "InstallLocation"),
        ] {
            if let Some(raw) = win_shell_reg::read_hklm_string(subkey, value) {
                let candidate = PathBuf::from(raw);
                if candidate.is_file() {
                    return Some(candidate);
                }
                let nested = candidate.join("EA Desktop").join("EADesktop.exe");
                if nested.is_file() {
                    return Some(nested);
                }
                let direct = candidate.join("EADesktop.exe");
                if direct.is_file() {
                    return Some(direct);
                }
            }
        }
    }

    let fallback =
        PathBuf::from(r"C:\Program Files\Electronic Arts\EA Desktop\EA Desktop\EADesktop.exe");
    fallback.is_file().then_some(fallback)
}

fn discover_steam_exe() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(raw) = win_shell_reg::read_hkcu_string(r"Software\Valve\Steam", "SteamExe") {
            let path = PathBuf::from(raw);
            if path.is_file() {
                return Some(path);
            }
        }
        if let Some(raw) = win_shell_reg::read_hkcu_string(r"Software\Valve\Steam", "SteamPath") {
            let path = PathBuf::from(raw).join("steam.exe");
            if path.is_file() {
                return Some(path);
            }
        }
        if let Some(raw) = win_shell_reg::read_hklm_string(r"SOFTWARE\Valve\Steam", "InstallPath") {
            let path = PathBuf::from(raw).join("steam.exe");
            if path.is_file() {
                return Some(path);
            }
        }
    }

    let fallback = PathBuf::from(r"C:\Program Files (x86)\Steam\steam.exe");
    fallback.is_file().then_some(fallback)
}

fn discover_steam_libraries(steam_exe: Option<&Path>) -> Vec<PathBuf> {
    let mut libs = Vec::new();
    let Some(root) = steam_exe.and_then(Path::parent) else {
        return libs;
    };
    libs.push(root.to_path_buf());
    let vdf_path = root.join("steamapps").join("libraryfolders.vdf");
    if let Ok(content) = fs::read_to_string(&vdf_path) {
        for lib in parse_steam_library_folders_vdf(&content) {
            if !libs.iter().any(|existing| existing == &lib) {
                libs.push(lib);
            }
        }
    }
    libs
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_shell_reg {
    use std::path::PathBuf;

    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };
    use windows::Win32::UI::Shell::{FOLDERID_Documents, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    use windows::core::{PCWSTR, PWSTR};

    struct CoTaskMemGuard(PWSTR);

    impl Drop for CoTaskMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Frees memory allocated by `SHGetKnownFolderPath`.
                unsafe {
                    CoTaskMemFree(Some(self.0.as_ptr().cast()));
                }
            }
        }
    }

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Closes a valid handle returned by `RegOpenKeyExW`.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    pub fn known_documents_dir() -> Option<PathBuf> {
        // SAFETY: Standard Shell API call resolving the user's real Documents folder.
        let raw =
            unsafe { SHGetKnownFolderPath(&FOLDERID_Documents, KF_FLAG_DEFAULT, None) }.ok()?;
        let guard = CoTaskMemGuard(raw);
        // SAFETY: `SHGetKnownFolderPath` returns a valid NUL-terminated UTF-16 string.
        let text = unsafe { guard.0.to_string() }.ok()?;
        if text.is_empty() {
            None
        } else {
            Some(PathBuf::from(text))
        }
    }

    pub fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
        read_reg_string(
            HKEY_LOCAL_MACHINE,
            subkey,
            value_name,
            KEY_READ | KEY_WOW64_64KEY,
        )
        .or_else(|| {
            read_reg_string(
                HKEY_LOCAL_MACHINE,
                subkey,
                value_name,
                KEY_READ | KEY_WOW64_32KEY,
            )
        })
    }

    pub fn read_hkcu_string(subkey: &str, value_name: &str) -> Option<String> {
        read_reg_string(
            HKEY_CURRENT_USER,
            subkey,
            value_name,
            KEY_READ | KEY_WOW64_64KEY,
        )
        .or_else(|| {
            read_reg_string(
                HKEY_CURRENT_USER,
                subkey,
                value_name,
                KEY_READ | KEY_WOW64_32KEY,
            )
        })
    }

    fn read_reg_string(
        root: HKEY,
        subkey: &str,
        value_name: &str,
        access: windows::Win32::System::Registry::REG_SAM_FLAGS,
    ) -> Option<String> {
        let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let name_w: Vec<u16> = value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey = HKEY::default();
        // SAFETY: Valid NUL-terminated UTF-16 subkey string and output key handle.
        let status = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                Some(0),
                access,
                &raw mut hkey,
            )
        };
        if status.is_err() {
            return None;
        }
        let guard = RegKeyGuard(hkey);

        let mut val_type = REG_VALUE_TYPE::default();
        let mut size_bytes = 0u32;
        // SAFETY: First query determines required byte buffer length.
        let probe = unsafe {
            RegQueryValueExW(
                guard.0,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&raw mut val_type),
                None,
                Some(&raw mut size_bytes),
            )
        };
        if probe.is_err() || size_bytes == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
            return None;
        }

        let word_count = usize::try_from(size_bytes).ok()?.div_ceil(2);
        let mut buf = vec![0u16; word_count];
        let mut actual_bytes = size_bytes;
        // SAFETY: `buf` is properly sized for `actual_bytes` UTF-16 bytes.
        let read_status = unsafe {
            RegQueryValueExW(
                guard.0,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&raw mut val_type),
                Some(buf.as_mut_ptr().cast()),
                Some(&raw mut actual_bytes),
            )
        };
        if read_status.is_err() {
            return None;
        }
        let nul_pos = buf.iter().position(|&ch| ch == 0).unwrap_or(buf.len());
        let text = String::from_utf16_lossy(&buf[..nul_pos]).trim().to_owned();
        if text.is_empty() { None } else { Some(text) }
    }
}
