//! Secure auto-updater compatible with standard users, elevated admins, and
//! Windows Built-in Administrator (`RID 500`): `SemVer` comparison, strict
//! notify-once-per-version persistence, mandatory constant-time SHA-256
//! verification, and atomic `.old` self-replacement.

use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue, USER_AGENT};
use rr_core::{AppConfig, AppPaths, UpdatesConfig};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::SystemError;

/// Default GitHub Releases API endpoint queried for updates.
pub const DEFAULT_RELEASES_API_URL: &str =
    "https://api.github.com/repos/EBONIGHTfr/Rivals-Revive/releases/latest";
/// Default HTTP request timeout for update checks and downloads.
pub const DEFAULT_UPDATER_TIMEOUT: Duration = Duration::from_secs(15);
/// Hard upper bound for release manifest JSON payloads (`512 KiB`).
pub const MAX_RELEASE_MANIFEST_BYTES: usize = 512 * 1024;
/// Hard upper bound for downloaded update binaries (`128 MiB`).
pub const MAX_UPDATE_BINARY_BYTES: u64 = 128 * 1024 * 1024;
/// Default release asset suffix matched on Windows x64.
pub const DEFAULT_ASSET_SUFFIX: &str = "windows-x64.exe";
/// Default companion checksum manifest asset name.
pub const DEFAULT_CHECKSUM_ASSET: &str = "SHA256SUMS.txt";

/// Parsed `SemVer` 2.0.0 version supporting optional `v` prefix, pre-release, and build metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    /// Major version component.
    pub major: u64,
    /// Minor version component.
    pub minor: u64,
    /// Patch version component.
    pub patch: u64,
    /// Optional pre-release identifier (e.g. `rc.1`, `beta.2`).
    pub pre: Option<String>,
}

impl SemVer {
    /// Parses a `SemVer` string (allowing leading `v`/`V` and ignoring `+build` metadata).
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::UpdateCheckFailed`] when the format is invalid.
    pub fn parse(raw: &str) -> Result<Self, SystemError> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let without_build = without_v.split('+').next().unwrap_or("");
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => {
                if p.trim().is_empty() {
                    return Err(SystemError::UpdateCheckFailed(format!(
                        "invalid empty pre-release in version '{raw}'"
                    )));
                }
                (c, Some(p.trim().to_owned()))
            }
            None => (without_build, None),
        };

        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(SystemError::UpdateCheckFailed(format!(
                "invalid SemVer '{raw}': expected MAJOR.MINOR.PATCH"
            )));
        }
        let major = parse_num(parts[0], raw)?;
        let minor = parse_num(parts[1], raw)?;
        let patch = parse_num(parts[2], raw)?;
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| compare_prerelease(self.pre.as_deref(), other.pre.as_deref()))
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Configuration for [`UpdaterClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterConfig {
    /// HTTPS URL pointing to the latest release JSON manifest.
    pub release_api_url: String,
    /// Timeout applied to HTTP requests.
    pub timeout: Duration,
    /// Allows `http://` **only** on `127.0.0.1` / `localhost` during local tests.
    pub allow_insecure_loopback: bool,
    /// Filename suffix identifying the downloadable Windows binary asset.
    pub asset_suffix: String,
    /// Companion checksum file name (e.g. `SHA256SUMS.txt`).
    pub checksum_asset_name: String,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            release_api_url: DEFAULT_RELEASES_API_URL.to_owned(),
            timeout: DEFAULT_UPDATER_TIMEOUT,
            allow_insecure_loopback: false,
            asset_suffix: DEFAULT_ASSET_SUFFIX.to_owned(),
            checksum_asset_name: DEFAULT_CHECKSUM_ASSET.to_owned(),
        }
    }
}

impl UpdaterConfig {
    /// Builds a loopback-only configuration for local mock release server tests.
    #[must_use]
    pub fn local_test(release_api_url: impl Into<String>) -> Self {
        Self {
            release_api_url: release_api_url.into(),
            allow_insecure_loopback: true,
            ..Self::default()
        }
    }
}

/// Resolved release metadata ready for notification or verified download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    /// Parsed `SemVer` version.
    pub version: SemVer,
    /// Original tag name (e.g. `"v0.2.0"`).
    pub tag_name: String,
    /// Human-friendly release page URL.
    pub release_url: String,
    /// Release notes / changelog markdown body.
    pub notes: String,
    /// Matched asset filename.
    pub asset_name: String,
    /// Direct download URL for the binary asset.
    pub download_url: String,
    /// Reported asset byte size.
    pub asset_size: u64,
    /// Expected lowercase hex SHA-256 digest (`Some` required before installing).
    pub sha256_hex: Option<String>,
}

/// Whether an update check was triggered automatically on startup or manually by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateCheckMode {
    /// Background/startup check obeying `auto_check` and notify-once-per-version rules.
    Automatic,
    /// Explicit user-triggered check from Settings.
    Manual,
}

/// Decision returned after evaluating a remote release against local version and config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    /// Automatic check skipped because the user disabled automatic update checks.
    SkippedAutoDisabled,
    /// Current version is equal to or newer than the latest release.
    UpToDate {
        /// Installed version.
        current: SemVer,
        /// Remote latest version.
        latest: SemVer,
    },
    /// Newer version exists, but automatic notification was already shown once and silenced permanently.
    AlreadyNotifiedSilenced {
        /// Silenced release metadata.
        release: ReleaseInfo,
    },
    /// Newer version is available and should be shown to the user.
    UpdateAvailable {
        /// Available release metadata.
        release: ReleaseInfo,
        /// `true` when the UI should display the update banner/notification.
        should_notify_banner: bool,
    },
}

/// Evaluates whether a release triggers a notification, strictly enforcing the
/// **notify once and never again** rule in [`UpdateCheckMode::Automatic`].
pub fn evaluate_update_decision(
    current: &SemVer,
    latest: ReleaseInfo,
    mode: UpdateCheckMode,
    updates_cfg: &mut UpdatesConfig,
) -> UpdateCheckOutcome {
    if mode == UpdateCheckMode::Automatic && !updates_cfg.auto_check {
        return UpdateCheckOutcome::SkippedAutoDisabled;
    }
    if latest.version <= *current {
        return UpdateCheckOutcome::UpToDate {
            current: current.clone(),
            latest: latest.version,
        };
    }

    let ver_str = latest.version.to_string();
    match mode {
        UpdateCheckMode::Automatic => {
            if updates_cfg.last_notified_version.as_deref() == Some(ver_str.as_str()) {
                UpdateCheckOutcome::AlreadyNotifiedSilenced { release: latest }
            } else {
                updates_cfg.last_notified_version = Some(ver_str);
                UpdateCheckOutcome::UpdateAvailable {
                    release: latest,
                    should_notify_banner: true,
                }
            }
        }
        UpdateCheckMode::Manual => UpdateCheckOutcome::UpdateAvailable {
            release: latest,
            should_notify_banner: true,
        },
    }
}

/// Extracts the expected lowercase 64-hex SHA-256 digest for `asset_name` from a
/// `SHA256SUMS.txt` file or a single-line bare digest file.
#[must_use]
pub fn parse_sha256_from_sums(sums_text: &str, asset_name: &str) -> Option<String> {
    let non_empty: Vec<&str> = sums_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if non_empty.len() == 1 && is_hex_sha256(non_empty[0]) {
        return Some(non_empty[0].to_ascii_lowercase());
    }

    for line in non_empty {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        if !is_hex_sha256(hash) {
            continue;
        }
        let Some(file_token) = parts.next() else {
            continue;
        };
        let cleaned = file_token.trim_start_matches('*').trim_start_matches("./");
        if cleaned.eq_ignore_ascii_case(asset_name) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Computes the lowercase hex SHA-256 digest of an in-memory slice.
#[must_use]
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    bytes_to_hex(&Sha256::digest(bytes))
}

/// Computes the lowercase hex SHA-256 digest of a file using streaming reads.
///
/// # Errors
///
/// Returns [`SystemError::UpdateDownloadFailed`] if reading `path` fails.
pub fn compute_file_sha256_hex(path: &Path) -> Result<String, SystemError> {
    let mut file = File::open(path)
        .map_err(|err| SystemError::UpdateDownloadFailed(format!("open failed: {err}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| SystemError::UpdateDownloadFailed(format!("read failed: {err}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

/// Verifies `bytes` against `expected_hex` using constant-time byte comparison.
///
/// # Errors
///
/// Returns [`SystemError::UpdateChecksumMismatch`] if the digest is malformed or differs.
pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> Result<(), SystemError> {
    let expected = decode_sha256_hex(expected_hex)?;
    let actual = Sha256::digest(bytes);
    if bool::from(actual.as_slice().ct_eq(&expected)) {
        Ok(())
    } else {
        Err(SystemError::UpdateChecksumMismatch {
            expected: expected_hex.trim().to_ascii_lowercase(),
            actual: bytes_to_hex(&actual),
        })
    }
}

/// Verifies a file on disk against `expected_hex` using constant-time byte comparison.
///
/// # Errors
///
/// Returns [`SystemError::UpdateDownloadFailed`] on I/O failure or
/// [`SystemError::UpdateChecksumMismatch`] on digest mismatch.
pub fn verify_sha256_file(path: &Path, expected_hex: &str) -> Result<(), SystemError> {
    let expected = decode_sha256_hex(expected_hex)?;
    let actual_hex = compute_file_sha256_hex(path)?;
    let actual = decode_sha256_hex(&actual_hex)?;
    if bool::from(actual.ct_eq(&expected)) {
        Ok(())
    } else {
        Err(SystemError::UpdateChecksumMismatch {
            expected: expected_hex.trim().to_ascii_lowercase(),
            actual: actual_hex,
        })
    }
}

/// HTTPS updater client built on `reqwest` + `rustls`.
#[derive(Debug, Clone)]
pub struct UpdaterClient {
    http: reqwest::Client,
    config: UpdaterConfig,
}

impl UpdaterClient {
    /// Validates `config.release_api_url` and initializes the TLS HTTP client.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::UpdateCheckFailed`] if the URL is insecure or client init fails.
    pub fn new(config: &UpdaterConfig) -> Result<Self, SystemError> {
        validate_url(&config.release_api_url, config.allow_insecure_loopback)?;

        let mut headers = HeaderMap::new();
        let ua = format!("Rivals-Revive/{}", rr_core::APP_VERSION);
        let ua_val = HeaderValue::from_str(&ua)
            .map_err(|err| SystemError::UpdateCheckFailed(err.to_string()))?;
        headers.insert(USER_AGENT, ua_val);
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/vnd.github+json"),
        );

        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(config.timeout)
            .build()
            .map_err(|err| SystemError::UpdateCheckFailed(format!("HTTP init failed: {err}")))?;

        Ok(Self {
            http,
            config: config.clone(),
        })
    }

    /// Queries the configured release API endpoint and parses [`ReleaseInfo`].
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::UpdateCheckFailed`] on network, status, or manifest errors.
    pub async fn fetch_latest_release(&self) -> Result<ReleaseInfo, SystemError> {
        let resp = self
            .http
            .get(&self.config.release_api_url)
            .send()
            .await
            .map_err(|err| SystemError::UpdateCheckFailed(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(SystemError::UpdateCheckFailed(format!(
                "release API returned HTTP {}",
                resp.status()
            )));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|err| SystemError::UpdateCheckFailed(err.to_string()))?;
        if body.len() > MAX_RELEASE_MANIFEST_BYTES {
            return Err(SystemError::UpdateCheckFailed(format!(
                "release manifest exceeds {MAX_RELEASE_MANIFEST_BYTES} bytes"
            )));
        }
        let raw: GhRelease = serde_json::from_slice(&body).map_err(|err| {
            SystemError::UpdateCheckFailed(format!("invalid release JSON: {err}"))
        })?;
        if raw.draft {
            return Err(SystemError::UpdateCheckFailed(
                "latest release is marked as draft".to_owned(),
            ));
        }

        let version = SemVer::parse(&raw.tag_name)?;
        let binary_asset = raw
            .assets
            .iter()
            .find(|a| {
                a.name
                    .to_ascii_lowercase()
                    .ends_with(&self.config.asset_suffix.to_ascii_lowercase())
            })
            .ok_or_else(|| {
                SystemError::UpdateCheckFailed(format!(
                    "release {} does not include asset matching '*{}'",
                    raw.tag_name, self.config.asset_suffix
                ))
            })?;
        validate_url(
            &binary_asset.browser_download_url,
            self.config.allow_insecure_loopback,
        )?;

        let sha256_hex = self.resolve_asset_sha256(binary_asset, &raw.assets).await?;

        Ok(ReleaseInfo {
            version,
            tag_name: raw.tag_name,
            release_url: raw.html_url,
            notes: raw.body.unwrap_or_default(),
            asset_name: binary_asset.name.clone(),
            download_url: binary_asset.browser_download_url.clone(),
            asset_size: binary_asset.size,
            sha256_hex,
        })
    }

    /// Executes an automatic or manual update check, skipping network I/O entirely
    /// when `mode == Automatic && !config.updates.auto_check`, and persisting
    /// `last_notified_version` atomically when a new version is notified once.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::UpdateCheckFailed`] if checking or saving config fails.
    pub async fn check_for_updates(
        &self,
        current: &SemVer,
        mode: UpdateCheckMode,
        config: &mut AppConfig,
        paths: Option<&AppPaths>,
    ) -> Result<UpdateCheckOutcome, SystemError> {
        if mode == UpdateCheckMode::Automatic && !config.updates.auto_check {
            return Ok(UpdateCheckOutcome::SkippedAutoDisabled);
        }

        let prev_notified = config.updates.last_notified_version.clone();
        let latest = self.fetch_latest_release().await?;
        let outcome = evaluate_update_decision(current, latest, mode, &mut config.updates);

        if let Some(app_paths) = paths
            && config.updates.last_notified_version != prev_notified
        {
            config
                .save(app_paths)
                .map_err(|err| SystemError::UpdateCheckFailed(err.to_string()))?;
        }
        Ok(outcome)
    }

    /// Downloads `release.download_url` into `staging_dir`, enforces the size cap,
    /// and verifies the mandatory SHA-256 checksum (discarding tampered files).
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::UpdateDownloadFailed`] or [`SystemError::UpdateChecksumMismatch`].
    pub async fn download_and_verify(
        &self,
        release: &ReleaseInfo,
        staging_dir: &Path,
    ) -> Result<PathBuf, SystemError> {
        let Some(expected_sha) = release.sha256_hex.as_deref() else {
            return Err(SystemError::UpdateDownloadFailed(
                "release is missing a required SHA-256 checksum".to_owned(),
            ));
        };
        validate_url(&release.download_url, self.config.allow_insecure_loopback)?;
        if release.asset_size > MAX_UPDATE_BINARY_BYTES {
            return Err(SystemError::UpdateDownloadFailed(format!(
                "update asset exceeds {MAX_UPDATE_BINARY_BYTES} bytes"
            )));
        }

        fs::create_dir_all(staging_dir)
            .map_err(|err| SystemError::UpdateDownloadFailed(err.to_string()))?;
        let part_path = staging_dir.join(format!("update-{}.part", release.version));
        let verified_path = staging_dir.join(format!("update-{}.verified", release.version));

        let resp = self
            .http
            .get(&release.download_url)
            .send()
            .await
            .map_err(|err| SystemError::UpdateDownloadFailed(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(SystemError::UpdateDownloadFailed(format!(
                "download returned HTTP {}",
                resp.status()
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| SystemError::UpdateDownloadFailed(err.to_string()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_UPDATE_BINARY_BYTES {
            return Err(SystemError::UpdateDownloadFailed(format!(
                "downloaded update exceeds {MAX_UPDATE_BINARY_BYTES} bytes"
            )));
        }

        write_synced_file(&part_path, &bytes)?;
        if let Err(err) = verify_sha256_file(&part_path, expected_sha) {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }
        if verified_path.exists() {
            let _ = fs::remove_file(&verified_path);
        }
        fs::rename(&part_path, &verified_path).map_err(|err| {
            let _ = fs::remove_file(&part_path);
            SystemError::UpdateDownloadFailed(format!("failed to finalize staged file: {err}"))
        })?;
        Ok(verified_path)
    }

    async fn resolve_asset_sha256(
        &self,
        binary: &GhAsset,
        all_assets: &[GhAsset],
    ) -> Result<Option<String>, SystemError> {
        if let Some(digest) = &binary.digest
            && let Some(hex) = digest.strip_prefix("sha256:")
            && is_hex_sha256(hex)
        {
            return Ok(Some(hex.to_ascii_lowercase()));
        }

        let companion_sha = format!("{}.sha256", binary.name);
        let Some(sums_asset) = all_assets.iter().find(|a| {
            a.name
                .eq_ignore_ascii_case(&self.config.checksum_asset_name)
                || a.name.eq_ignore_ascii_case(&companion_sha)
        }) else {
            return Ok(None);
        };
        validate_url(
            &sums_asset.browser_download_url,
            self.config.allow_insecure_loopback,
        )?;
        let resp = self
            .http
            .get(&sums_asset.browser_download_url)
            .send()
            .await
            .map_err(|err| {
                SystemError::UpdateCheckFailed(format!("checksum fetch failed: {err}"))
            })?;
        if !resp.status().is_success() {
            return Err(SystemError::UpdateCheckFailed(format!(
                "checksum asset returned HTTP {}",
                resp.status()
            )));
        }
        let text = resp.text().await.map_err(|err| {
            SystemError::UpdateCheckFailed(format!("checksum read failed: {err}"))
        })?;
        Ok(parse_sha256_from_sums(&text, &binary.name))
    }
}

/// Returns the sibling `.old` backup path used during atomic self-replacement.
#[must_use]
pub fn backup_exe_path(current_exe: &Path) -> PathBuf {
    let mut name = current_exe.file_name().map_or_else(
        || "rr-app.exe".to_owned(),
        |s| s.to_string_lossy().into_owned(),
    );
    name.push_str(".old");
    current_exe
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(name)
}

/// Removes any leftover `<current_exe>.old` binary from a prior update on startup.
#[must_use]
pub fn cleanup_previous_update_backup(current_exe: &Path) -> bool {
    let old = backup_exe_path(current_exe);
    if old.exists() {
        fs::remove_file(old).is_ok()
    } else {
        false
    }
}

/// Atomically replaces `current_exe` with `verified_staged_exe` using a sibling
/// `.old` backup so it succeeds identically under standard users, elevated admins,
/// and Windows Built-in Administrator (`RID 500`) without broken UAC prompts.
///
/// # Errors
///
/// Returns [`SystemError::UpdateApplyFailed`] (and rolls back when possible) on failure.
pub fn apply_staged_binary(
    current_exe: &Path,
    verified_staged_exe: &Path,
) -> Result<PathBuf, SystemError> {
    if !verified_staged_exe.is_file() {
        return Err(SystemError::UpdateApplyFailed(
            "staged update file does not exist".to_owned(),
        ));
    }
    let parent = current_exe.parent().unwrap_or_else(|| Path::new("."));
    let sibling_tmp = parent.join(format!(".update.{}.tmp", std::process::id()));
    let backup_path = backup_exe_path(current_exe);

    fs::copy(verified_staged_exe, &sibling_tmp).map_err(|err| {
        SystemError::UpdateApplyFailed(format!("failed to copy staged update: {err}"))
    })?;

    if backup_path.exists() {
        let _ = fs::remove_file(&backup_path);
    }

    if current_exe.exists()
        && let Err(err) = fs::rename(current_exe, &backup_path)
    {
        let _ = fs::remove_file(&sibling_tmp);
        return Err(SystemError::UpdateApplyFailed(format!(
            "failed to move current binary aside: {err}"
        )));
    }

    if let Err(err) = fs::rename(&sibling_tmp, current_exe) {
        if backup_path.exists() {
            let _ = fs::rename(&backup_path, current_exe);
        }
        let _ = fs::remove_file(&sibling_tmp);
        return Err(SystemError::UpdateApplyFailed(format!(
            "failed to activate new binary (rolled back): {err}"
        )));
    }

    Ok(backup_path)
}

/// Spawns the newly installed executable directly without shell or UAC indirection.
///
/// # Errors
///
/// Returns [`SystemError::UpdateApplyFailed`] if spawning fails.
pub fn relaunch_updated_exe(exe_path: &Path, extra_args: &[&str]) -> Result<(), SystemError> {
    let mut cmd = Command::new(exe_path);
    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
    cmd.args(extra_args)
        .spawn()
        .map_err(|err| SystemError::UpdateApplyFailed(format!("failed to relaunch app: {err}")))?;
    Ok(())
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

fn parse_num(part: &str, full: &str) -> Result<u64, SystemError> {
    part.parse::<u64>()
        .map_err(|_| SystemError::UpdateCheckFailed(format!("invalid numeric part in '{full}'")))
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(xa), Some(xb)) => {
                        let ord = match (xa.parse::<u64>(), xb.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => xa.cmp(xb),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

fn validate_url(url: &str, allow_insecure_loopback: bool) -> Result<(), SystemError> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        let host = trimmed
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("");
        if host.is_empty() {
            return Err(SystemError::UpdateCheckFailed(
                "update URL is missing a host".to_owned(),
            ));
        }
        return Ok(());
    }
    if allow_insecure_loopback && let Some(rest) = trimmed.strip_prefix("http://") {
        let host_port = rest.split('/').next().unwrap_or("");
        let host = host_port.split(':').next().unwrap_or("");
        if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
            return Ok(());
        }
    }
    Err(SystemError::UpdateCheckFailed(
        "update URLs must use https://".to_owned(),
    ))
}

fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], SystemError> {
    let trimmed = hex.trim();
    if !is_hex_sha256(trimmed) {
        return Err(SystemError::UpdateChecksumMismatch {
            expected: trimmed.to_owned(),
            actual: "<invalid-hex>".to_owned(),
        });
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| SystemError::UpdateChecksumMismatch {
            expected: trimmed.to_owned(),
            actual: "<invalid-hex>".to_owned(),
        })?;
        let lo =
            hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| SystemError::UpdateChecksumMismatch {
                expected: trimmed.to_owned(),
                actual: "<invalid-hex>".to_owned(),
            })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn write_synced_file(path: &Path, bytes: &[u8]) -> Result<(), SystemError> {
    let mut file = File::create(path)
        .map_err(|err| SystemError::UpdateDownloadFailed(format!("create failed: {err}")))?;
    file.write_all(bytes)
        .map_err(|err| SystemError::UpdateDownloadFailed(format!("write failed: {err}")))?;
    file.sync_all()
        .map_err(|err| SystemError::UpdateDownloadFailed(format!("sync failed: {err}")))?;
    Ok(())
}
