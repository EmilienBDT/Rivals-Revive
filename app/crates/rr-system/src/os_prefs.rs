//! Read-only Windows preference detection for first launch: system color theme
//! (`AppsUseLightTheme`) and UI locale (`GetUserDefaultLocaleName`).

/// Detected operating system color theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemTheme {
    /// Light mode (`AppsUseLightTheme = 1` or unset).
    Light,
    /// Dark mode (`AppsUseLightTheme = 0`).
    Dark,
}

/// Converts a raw `AppsUseLightTheme` registry `DWORD` into [`SystemTheme`].
#[must_use]
pub const fn theme_from_apps_use_light_dword(value: Option<u32>) -> SystemTheme {
    match value {
        Some(0) => SystemTheme::Dark,
        Some(_) | None => SystemTheme::Light,
    }
}

/// Detects the current Windows user's app color theme preference.
#[must_use]
pub fn detect_system_theme() -> SystemTheme {
    #[cfg(windows)]
    {
        theme_from_apps_use_light_dword(win_prefs::read_apps_use_light_theme())
    }
    #[cfg(not(windows))]
    {
        SystemTheme::Light
    }
}

/// Normalizes a locale string (e.g. `"fr_FR"` -> `"fr-FR"`, empty -> `"en-US"`).
#[must_use]
pub fn normalize_locale_tag(raw: &str) -> String {
    let trimmed = raw.trim().replace('_', "-");
    if trimmed.is_empty() {
        "en-US".to_owned()
    } else {
        trimmed
    }
}

/// Detects the Windows user's default UI locale tag (e.g. `"fr-FR"`, `"en-US"`).
#[must_use]
pub fn detect_system_locale() -> String {
    #[cfg(windows)]
    {
        if let Some(raw) = win_prefs::default_locale_name() {
            return normalize_locale_tag(&raw);
        }
    }
    if let Some(env_lang) = std::env::var_os("LANG") {
        let text = env_lang.to_string_lossy();
        let stripped = text.split('.').next().unwrap_or("");
        return normalize_locale_tag(stripped);
    }
    "en-US".to_owned()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_prefs {
    use windows::Win32::Globalization::GetUserDefaultLocaleName;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Paired strictly with `RegOpenKeyExW`.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    pub fn read_apps_use_light_theme() -> Option<u32> {
        let subkey_w: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let name_w: Vec<u16> = "AppsUseLightTheme"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey = HKEY::default();
        // SAFETY: Valid NUL-terminated UTF-16 subkey and read-only access.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
                Some(0),
                KEY_READ,
                &raw mut hkey,
            )
        };
        if status.is_err() {
            return None;
        }
        let guard = RegKeyGuard(hkey);

        let mut val_type = REG_VALUE_TYPE::default();
        let mut dword = 0u32;
        let mut size_bytes = u32::try_from(std::mem::size_of::<u32>()).ok()?;
        // SAFETY: Reading a 4-byte `REG_DWORD` into `dword`.
        let res = unsafe {
            RegQueryValueExW(
                guard.0,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&raw mut val_type),
                Some((&raw mut dword).cast()),
                Some(&raw mut size_bytes),
            )
        };
        if res.is_err() || val_type != REG_DWORD {
            return None;
        }
        Some(dword)
    }

    pub fn default_locale_name() -> Option<String> {
        const LOCALE_NAME_MAX_LENGTH: usize = 85;
        let mut buf = [0u16; LOCALE_NAME_MAX_LENGTH];
        // SAFETY: `buf` has length `LOCALE_NAME_MAX_LENGTH` as required by Win32 docs.
        let written = unsafe { GetUserDefaultLocaleName(&mut buf) };
        if written <= 1 {
            return None;
        }
        let len = usize::try_from(written - 1).ok()?.min(buf.len());
        let text = String::from_utf16_lossy(&buf[..len]).trim().to_owned();
        if text.is_empty() { None } else { Some(text) }
    }
}
