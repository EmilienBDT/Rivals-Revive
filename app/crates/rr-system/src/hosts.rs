//! Atomic, encoding-preserving management of the Windows `hosts` file with
//! anti-injection validation, rotating backups, first-line conflict cleanup,
//! DNS cache flush, post-write verification, and RAII auto-restore.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_core::{AppPaths, restrict_path_to_current_user};

use crate::error::SystemError;

/// Default EA Redirector hostname redirected toward the local bridge/server.
pub const REDIRECTOR_HOSTNAME: &str = "gosredirector.ea.com";
/// Opening marker for the managed Rivals Revive block in `hosts`.
pub const MANAGED_BLOCK_START: &str = "# >>> Rivals Revive";
/// Closing marker for the managed Rivals Revive block in `hosts`.
pub const MANAGED_BLOCK_END: &str = "# <<< Rivals Revive";
/// Maximum number of rotating `hosts` backups preserved in the backup directory.
pub const MAX_HOSTS_BACKUPS: usize = 5;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const CP1252_HIGH_MAP: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Detected character encoding of an existing `hosts` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostsEncoding {
    /// UTF-8 without byte-order mark.
    Utf8,
    /// UTF-8 with leading `EF BB BF` byte-order mark.
    Utf8Bom,
    /// Legacy Windows-1252 (ANSI) single-byte encoding.
    Windows1252,
}

/// Detected line ending convention of an existing `hosts` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnding {
    /// Windows `\r\n`.
    Crlf,
    /// Unix `\n`.
    Lf,
}

impl LineEnding {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Crlf => "\r\n",
            Self::Lf => "\n",
        }
    }
}

/// One active (uncommented) entry matching the target hostname in `hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsEntry {
    /// 1-based line number in the `hosts` file.
    pub line_number: usize,
    /// IP address token on that line.
    pub ip: String,
    /// All hostname tokens on that line.
    pub hostnames: Vec<String>,
    /// `true` when this line lies inside `# >>> Rivals Revive` ... `# <<< Rivals Revive`.
    pub in_managed_block: bool,
}

/// Snapshot of the redirection state for the target hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsRedirectStatus {
    /// `true` when the `hosts` file exists on disk.
    pub file_exists: bool,
    /// `true` when the effective first-line match equals the expected IP with no conflicts.
    pub active: bool,
    /// First active uncommented IP matching the target hostname (Windows DNS priority).
    pub effective_ip: Option<String>,
    /// Active matching entries inside the managed block.
    pub managed_entries: Vec<HostsEntry>,
    /// Active matching entries outside the managed block or pointing to a different IP.
    pub foreign_conflicts: Vec<HostsEntry>,
}

/// Safe, atomic manager for the system `hosts` file.
#[derive(Debug, Clone)]
pub struct HostsManager {
    hosts_path: PathBuf,
    backup_dir: PathBuf,
    target_hostname: String,
    flush_dns: bool,
}

impl HostsManager {
    /// Builds a manager targeting the OS `hosts` file (`%SystemRoot%\System32\drivers\etc\hosts`)
    /// with rotating backups stored under `paths.backups_dir()`.
    #[must_use]
    pub fn system_default(paths: &AppPaths) -> Self {
        Self {
            hosts_path: default_hosts_path(),
            backup_dir: paths.data_dir().join("hosts-backups"),
            target_hostname: REDIRECTOR_HOSTNAME.to_owned(),
            flush_dns: true,
        }
    }

    /// Builds a manager targeting custom file/backup paths (useful for isolated tests).
    #[must_use]
    pub fn with_paths(hosts_path: PathBuf, backup_dir: PathBuf, flush_dns: bool) -> Self {
        Self {
            hosts_path,
            backup_dir,
            target_hostname: REDIRECTOR_HOSTNAME.to_owned(),
            flush_dns,
        }
    }

    /// Overrides the managed target hostname after validating against injection.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::InvalidHostEntry`] if `hostname` fails RFC label validation.
    pub fn with_hostname(mut self, hostname: &str) -> Result<Self, SystemError> {
        self.target_hostname = validate_hostname(hostname)?;
        Ok(self)
    }

    /// Returns the managed `hosts` file path.
    #[must_use]
    pub fn hosts_path(&self) -> &Path {
        &self.hosts_path
    }

    /// Returns the rotating backup directory path.
    #[must_use]
    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// Returns the canonical lowercase target hostname.
    #[must_use]
    pub fn target_hostname(&self) -> &str {
        &self.target_hostname
    }

    /// Reads and inspects `hosts` without modifying it, evaluating first-line priority
    /// against `expected_ip`.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::HostsIo`] if reading an existing file fails.
    pub fn inspect(&self, expected_ip: Ipv4Addr) -> Result<HostsRedirectStatus, SystemError> {
        let Some(raw) = read_optional_bytes(&self.hosts_path)? else {
            return Ok(HostsRedirectStatus {
                file_exists: false,
                active: false,
                effective_ip: None,
                managed_entries: Vec::new(),
                foreign_conflicts: Vec::new(),
            });
        };
        let (text, _encoding) = decode_hosts_bytes(&raw);
        Ok(inspect_hosts_text(
            &text,
            &self.target_hostname,
            &expected_ip.to_string(),
        ))
    }

    /// Atomically enables redirection of the target hostname to `target_ip`:
    /// backs up the existing file (rotating to the last 5), strips any old managed block
    /// and conflicting active entries (including shared lines), appends the clean block,
    /// flushes DNS (when enabled), and verifies the post-write state.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] on validation, permission, backup, write, DNS, or
    /// verification failure.
    pub fn enable_redirect(&self, target_ip: Ipv4Addr) -> Result<HostsRedirectStatus, SystemError> {
        let target_host = validate_hostname(&self.target_hostname)?;
        let target_ip_str = target_ip.to_string();

        let existing = read_optional_bytes(&self.hosts_path)?;
        let (decoded, encoding, line_ending) = match existing {
            Some(bytes) => {
                self.create_backup(&bytes)?;
                let (text, enc) = decode_hosts_bytes(&bytes);
                let eol = detect_line_ending(&text);
                (text, enc, eol)
            }
            None => (String::new(), HostsEncoding::Utf8, LineEnding::Crlf),
        };

        let mut cleaned_lines = strip_managed_and_conflicting_lines(&decoded, &target_host);
        trim_trailing_blank_lines(&mut cleaned_lines);
        if !cleaned_lines.is_empty() {
            cleaned_lines.push(String::new());
        }
        cleaned_lines.push(MANAGED_BLOCK_START.to_owned());
        cleaned_lines.push(format!("{target_ip_str} {target_host}"));
        cleaned_lines.push(MANAGED_BLOCK_END.to_owned());

        let mut out = cleaned_lines.join(line_ending.as_str());
        out.push_str(line_ending.as_str());
        let encoded = encode_hosts_bytes(&out, encoding);

        write_hosts_atomic(&self.hosts_path, &encoded)?;
        if self.flush_dns {
            flush_os_dns_cache()?;
        }

        let status = self.inspect(target_ip)?;
        if !status.active
            || status.effective_ip.as_deref() != Some(target_ip_str.as_str())
            || !status.foreign_conflicts.is_empty()
        {
            return Err(SystemError::HostsVerificationFailed(format!(
                "expected {target_ip_str} {target_host} with zero conflicts, got effective_ip={:?} and {} conflict(s)",
                status.effective_ip,
                status.foreign_conflicts.len()
            )));
        }
        Ok(status)
    }

    /// Convenience wrapper redirecting `gosredirector.ea.com` to `127.0.0.1`.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if enabling or verifying redirection fails.
    pub fn enable_local_redirect(&self) -> Result<HostsRedirectStatus, SystemError> {
        self.enable_redirect(Ipv4Addr::LOCALHOST)
    }

    /// Removes the managed `# >>> Rivals Revive` block while preserving user comments,
    /// encoding, and line endings, then flushes DNS when enabled.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] on backup, I/O, permission, or DNS flush failure.
    pub fn disable_redirect(&self) -> Result<HostsRedirectStatus, SystemError> {
        let Some(bytes) = read_optional_bytes(&self.hosts_path)? else {
            return self.inspect(Ipv4Addr::LOCALHOST);
        };
        self.create_backup(&bytes)?;
        let (decoded, encoding) = decode_hosts_bytes(&bytes);
        let line_ending = detect_line_ending(&decoded);

        let mut lines = strip_managed_block_only(&decoded);
        trim_trailing_blank_lines(&mut lines);
        let out = if lines.is_empty() {
            String::new()
        } else {
            let mut joined = lines.join(line_ending.as_str());
            joined.push_str(line_ending.as_str());
            joined
        };
        let encoded = encode_hosts_bytes(&out, encoding);

        write_hosts_atomic(&self.hosts_path, &encoded)?;
        if self.flush_dns {
            flush_os_dns_cache()?;
        }
        self.inspect(Ipv4Addr::LOCALHOST)
    }

    /// Lists rotating backup files sorted newest-first.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::HostsIo`] if reading the backup directory fails.
    pub fn list_backups(&self) -> Result<Vec<PathBuf>, SystemError> {
        let entries = match fs::read_dir(&self.backup_dir) {
            Ok(iter) => iter,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(SystemError::HostsIo {
                    path: self.backup_dir.clone(),
                    source: err,
                });
            }
        };

        let mut backups: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|s| s.to_str()) == Some("bak")
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.starts_with("hosts."))
            })
            .collect();
        backups.sort_by(|a, b| b.cmp(a));
        Ok(backups)
    }

    /// Restores the most recent backup verbatim (byte-for-byte) and flushes DNS when enabled.
    /// Returns `Ok(None)` when no backup exists.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] on I/O, permission, or DNS flush failure.
    pub fn restore_latest_backup(&self) -> Result<Option<PathBuf>, SystemError> {
        let Some(latest) = self.list_backups()?.into_iter().next() else {
            return Ok(None);
        };
        let raw = fs::read(&latest).map_err(|source| SystemError::HostsIo {
            path: latest.clone(),
            source,
        })?;
        write_hosts_atomic(&self.hosts_path, &raw)?;
        if self.flush_dns {
            flush_os_dns_cache()?;
        }
        Ok(Some(latest))
    }

    /// Enables redirection and returns an RAII guard that restores `hosts` on drop.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if enabling or verifying redirection fails.
    pub fn activate_guard(&self, target_ip: Ipv4Addr) -> Result<HostsRedirectGuard, SystemError> {
        let _ = self.enable_redirect(target_ip)?;
        Ok(HostsRedirectGuard {
            manager: self.clone(),
            active: true,
        })
    }

    fn create_backup(&self, bytes: &[u8]) -> Result<PathBuf, SystemError> {
        fs::create_dir_all(&self.backup_dir).map_err(|source| SystemError::HostsIo {
            path: self.backup_dir.clone(),
            source,
        })?;
        let _ = restrict_path_to_current_user(&self.backup_dir);
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = self
            .backup_dir
            .join(format!("hosts.{millis:016}.{seq:06}.bak"));
        write_file_synced(&path, bytes)?;
        let _ = restrict_path_to_current_user(&path);
        self.prune_old_backups();
        Ok(path)
    }

    fn prune_old_backups(&self) {
        if let Ok(backups) = self.list_backups() {
            for old in backups.into_iter().skip(MAX_HOSTS_BACKUPS) {
                let _ = fs::remove_file(old);
            }
        }
    }
}

/// RAII guard that automatically removes the managed `hosts` block when dropped.
#[derive(Debug)]
pub struct HostsRedirectGuard {
    manager: HostsManager,
    active: bool,
}

impl HostsRedirectGuard {
    /// Explicitly restores `hosts` and consumes the guard.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError`] if disabling the redirect fails.
    pub fn restore(mut self) -> Result<HostsRedirectStatus, SystemError> {
        self.active = false;
        self.manager.disable_redirect()
    }

    /// Disarms automatic restoration on drop (only for explicit caller-managed teardown).
    pub fn disarm(mut self) {
        self.active = false;
    }
}

impl Drop for HostsRedirectGuard {
    fn drop(&mut self) {
        if self.active {
            if let Err(err) = self.manager.disable_redirect() {
                tracing::warn!(error = %err, "failed to restore hosts file during guard drop");
            }
            self.active = false;
        }
    }
}

/// Validates a DNS hostname against `hosts` injection (newlines, whitespace, comments,
/// control chars, invalid labels) and returns its canonical lowercase representation.
///
/// # Errors
///
/// Returns [`SystemError::InvalidHostEntry`] when invalid.
pub fn validate_hostname(host: &str) -> Result<String, SystemError> {
    let trimmed = host.trim().strip_suffix('.').unwrap_or_else(|| host.trim());
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(SystemError::InvalidHostEntry(
            "hostname must be 1..=253 ASCII characters".to_owned(),
        ));
    }
    if !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'#')
    {
        return Err(SystemError::InvalidHostEntry(
            "hostname contains forbidden whitespace, control, or comment characters".to_owned(),
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(SystemError::InvalidHostEntry(
                "each hostname label must be 1..=63 characters".to_owned(),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(SystemError::InvalidHostEntry(
                "hostname labels cannot start or end with '-'".to_owned(),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(SystemError::InvalidHostEntry(
                "hostname labels may only contain ASCII letters, digits, or '-'".to_owned(),
            ));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Detects encoding (`UTF-8`, `UTF-8 BOM`, or `Windows-1252`) and decodes losslessly.
#[must_use]
pub fn decode_hosts_bytes(bytes: &[u8]) -> (String, HostsEncoding) {
    if let Some(rest) = bytes.strip_prefix(&UTF8_BOM)
        && let Ok(text) = std::str::from_utf8(rest)
    {
        return (text.to_owned(), HostsEncoding::Utf8Bom);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return (text.to_owned(), HostsEncoding::Utf8);
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = if b < 0x80 {
            char::from(b)
        } else if b < 0xA0 {
            CP1252_HIGH_MAP[usize::from(b - 0x80)]
        } else {
            char::from(b)
        };
        out.push(ch);
    }
    (out, HostsEncoding::Windows1252)
}

/// Encodes `text` back using the detected [`HostsEncoding`].
#[must_use]
pub fn encode_hosts_bytes(text: &str, encoding: HostsEncoding) -> Vec<u8> {
    match encoding {
        HostsEncoding::Utf8 => text.as_bytes().to_vec(),
        HostsEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(UTF8_BOM.len() + text.len());
            out.extend_from_slice(&UTF8_BOM);
            out.extend_from_slice(text.as_bytes());
            out
        }
        HostsEncoding::Windows1252 => {
            let mut out = Vec::with_capacity(text.len());
            for ch in text.chars() {
                let code = ch as u32;
                if code < 0x80 || (0xA0..=0xFF).contains(&code) {
                    if let Ok(byte) = u8::try_from(code) {
                        out.push(byte);
                    }
                } else if let Some(idx) = CP1252_HIGH_MAP.iter().position(|&c| c == ch) {
                    if let Ok(offset) = u8::try_from(idx) {
                        out.push(0x80 + offset);
                    }
                } else {
                    out.push(b'?');
                }
            }
            out
        }
    }
}

fn detect_line_ending(text: &str) -> LineEnding {
    if text.contains("\r\n") || !text.contains('\n') {
        LineEnding::Crlf
    } else {
        LineEnding::Lf
    }
}

fn inspect_hosts_text(text: &str, target_host: &str, expected_ip: &str) -> HostsRedirectStatus {
    let mut in_block = false;
    let mut effective_ip: Option<String> = None;
    let mut managed_entries = Vec::new();
    let mut foreign_conflicts = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed == MANAGED_BLOCK_START {
            in_block = true;
            continue;
        }
        if trimmed == MANAGED_BLOCK_END {
            in_block = false;
            continue;
        }
        let Some((ip, hosts)) = parse_active_hosts_line(raw_line) else {
            continue;
        };
        if !hosts.iter().any(|h| h.eq_ignore_ascii_case(target_host)) {
            continue;
        }
        if effective_ip.is_none() {
            effective_ip = Some(ip.clone());
        }
        let entry = HostsEntry {
            line_number: idx + 1,
            ip: ip.clone(),
            hostnames: hosts,
            in_managed_block: in_block,
        };
        if in_block && ip == expected_ip {
            managed_entries.push(entry);
        } else {
            foreign_conflicts.push(entry);
        }
    }

    let active = effective_ip.as_deref() == Some(expected_ip)
        && foreign_conflicts.is_empty()
        && !managed_entries.is_empty();
    HostsRedirectStatus {
        file_exists: true,
        active,
        effective_ip,
        managed_entries,
        foreign_conflicts,
    }
}

fn strip_managed_block_only(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed == MANAGED_BLOCK_START {
            in_block = true;
            continue;
        }
        if trimmed == MANAGED_BLOCK_END {
            in_block = false;
            continue;
        }
        if !in_block {
            out.push(raw_line.to_owned());
        }
    }
    out
}

fn strip_managed_and_conflicting_lines(text: &str, target_host: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed == MANAGED_BLOCK_START {
            in_block = true;
            continue;
        }
        if trimmed == MANAGED_BLOCK_END {
            in_block = false;
            continue;
        }
        if in_block {
            continue;
        }
        match remove_host_from_line(raw_line, target_host) {
            HostLineEdit::Keep => out.push(raw_line.to_owned()),
            HostLineEdit::Replace(updated) => out.push(updated),
            HostLineEdit::Drop => {}
        }
    }
    out
}

enum HostLineEdit {
    Keep,
    Replace(String),
    Drop,
}

fn remove_host_from_line(line: &str, target_host: &str) -> HostLineEdit {
    let (data_part, comment_part) = match line.find('#') {
        Some(pos) => (&line[..pos], Some(&line[pos..])),
        None => (line, None),
    };
    let mut tokens = data_part.split_whitespace();
    let Some(ip) = tokens.next() else {
        return HostLineEdit::Keep;
    };
    let hosts: Vec<&str> = tokens.collect();
    if hosts.is_empty() || !hosts.iter().any(|h| h.eq_ignore_ascii_case(target_host)) {
        return HostLineEdit::Keep;
    }

    let kept: Vec<&str> = hosts
        .into_iter()
        .filter(|h| !h.eq_ignore_ascii_case(target_host))
        .collect();
    if kept.is_empty() {
        return HostLineEdit::Drop;
    }

    let leading_ws: String = line.chars().take_while(|c| c.is_whitespace()).collect();
    let mut rebuilt = format!("{leading_ws}{ip} {}", kept.join(" "));
    if let Some(comment) = comment_part {
        rebuilt.push(' ');
        rebuilt.push_str(comment);
    }
    HostLineEdit::Replace(rebuilt)
}

fn parse_active_hosts_line(line: &str) -> Option<(String, Vec<String>)> {
    let data = line.split('#').next()?.trim();
    if data.is_empty() {
        return None;
    }
    let mut tokens = data.split_whitespace();
    let ip = tokens.next()?.to_owned();
    let hosts: Vec<String> = tokens.map(str::to_owned).collect();
    if hosts.is_empty() {
        return None;
    }
    Some((ip, hosts))
}

fn trim_trailing_blank_lines(lines: &mut Vec<String>) {
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        let _ = lines.pop();
    }
}

fn default_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        root.join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, SystemError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(map_hosts_io(path, source, "read the hosts file")),
    }
}

fn write_hosts_atomic(target: &Path, bytes: &[u8]) -> Result<(), SystemError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|source| map_hosts_io(parent, source, "create the hosts directory"))?;

    clear_readonly_if_set(target);

    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hosts");
    let tmp_path = parent.join(format!(".{name}.{pid}.{seq}.tmp"));

    if let Err(err) = write_file_synced(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if fs::rename(&tmp_path, target).is_ok() {
        Ok(())
    } else {
        // Security suites on Windows sometimes deny atomic rename over `hosts`;
        // fall back to a synced direct overwrite before surfacing an error.
        let _ = fs::remove_file(&tmp_path);
        write_file_synced(target, bytes)
    }
}

fn write_file_synced(path: &Path, bytes: &[u8]) -> Result<(), SystemError> {
    let mut file =
        File::create(path).map_err(|source| map_hosts_io(path, source, "modify the hosts file"))?;
    file.write_all(bytes)
        .map_err(|source| map_hosts_io(path, source, "modify the hosts file"))?;
    file.sync_all()
        .map_err(|source| map_hosts_io(path, source, "modify the hosts file"))?;
    Ok(())
}

fn clear_readonly_if_set(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn map_hosts_io(path: &Path, source: std::io::Error, action: &str) -> SystemError {
    if source.kind() == ErrorKind::PermissionDenied {
        SystemError::ElevationRequired {
            action: action.to_owned(),
        }
    } else {
        SystemError::HostsIo {
            path: path.to_path_buf(),
            source,
        }
    }
}

fn flush_os_dns_cache() -> Result<(), SystemError> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let output = Command::new("ipconfig")
            .arg("/flushdns")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| SystemError::DnsFlushFailed(err.to_string()))?;
        if !output.status.success() {
            return Err(SystemError::DnsFlushFailed(format!(
                "ipconfig /flushdns exited with {}",
                output.status
            )));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new;
        Ok(())
    }
}
