//! Structured `tracing` logging with mandatory secret redaction, size-based
//! file rotation, thread-safe single-line output, real-time ring buffer for
//! the UI console, and anonymized bug report generation.

use core::fmt::{self, Write as _};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, SubscriberExt as _};

use crate::error::CoreError;
use crate::paths::AppPaths;
use crate::security::redact_secrets;
use crate::{APP_AUTHOR, APP_LICENSE, APP_NAME, APP_VERSION};

const LOG_FILE_PREFIX: &str = "rivals-revive-";
const LOG_FILE_SUFFIX: &str = ".log";

static LOG_SEQ: AtomicU64 = AtomicU64::new(0);

/// Severity levels exposed for UI console filtering and log configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Fine-grained diagnostic traces.
    Trace,
    /// Developer debugging details.
    Debug,
    /// Normal operational milestones.
    Info,
    /// Recoverable anomalies.
    Warn,
    /// Failures requiring attention.
    Error,
}

impl LogLevel {
    /// Returns the uppercase fixed-width label used in log lines.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    /// Converts to a `tracing_subscriber` [`LevelFilter`].
    #[must_use]
    pub const fn to_level_filter(self) -> LevelFilter {
        match self {
            Self::Trace => LevelFilter::TRACE,
            Self::Debug => LevelFilter::DEBUG,
            Self::Info => LevelFilter::INFO,
            Self::Warn => LevelFilter::WARN,
            Self::Error => LevelFilter::ERROR,
        }
    }
}

impl From<Level> for LogLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warn,
            Level::ERROR => Self::Error,
        }
    }
}

/// One structured, already-redacted single-line log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Unix timestamp in milliseconds when the event was captured.
    pub timestamp_unix_ms: u64,
    /// Event severity level.
    pub level: LogLevel,
    /// Originating module target (e.g. `rr_server::lobby`).
    pub target: String,
    /// Redacted single-line formatted message and fields.
    pub message: String,
}

impl LogEntry {
    /// Formats the entry as one guaranteed single line for files and console display.
    #[must_use]
    pub fn format_line(&self) -> String {
        let single_target = flatten_newlines(&self.target);
        let single_msg = flatten_newlines(&self.message);
        format!(
            "[{}][{:<5}][{}] {}",
            self.timestamp_unix_ms,
            self.level.as_str(),
            single_target,
            single_msg
        )
    }
}

/// Filtering criteria for the UI console and history viewer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    /// Optional minimum severity level to include.
    pub min_level: Option<LogLevel>,
    /// Optional target prefix (e.g. `"rr_server"`).
    pub target_prefix: Option<String>,
    /// Optional case-insensitive substring matched against message and target.
    pub search: Option<String>,
}

impl LogFilter {
    /// Returns `true` when `entry` satisfies every active filter criterion.
    #[must_use]
    pub fn matches(&self, entry: &LogEntry) -> bool {
        if let Some(min) = self.min_level
            && entry.level < min
        {
            return false;
        }
        if let Some(prefix) = &self.target_prefix
            && !entry.target.starts_with(prefix)
        {
            return false;
        }
        if let Some(query) = &self.search {
            let trimmed = query.trim();
            if !trimmed.is_empty() {
                let needle = trimmed.to_ascii_lowercase();
                let in_msg = entry.message.to_ascii_lowercase().contains(&needle);
                let in_target = entry.target.to_ascii_lowercase().contains(&needle);
                if !in_msg && !in_target {
                    return false;
                }
            }
        }
        true
    }
}

/// Configuration for rotating file logs and the live UI ring buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoggingConfig {
    /// Maximum number of log files retained in `logs/`.
    pub max_files: usize,
    /// Soft byte limit after which the sink rolls over to a new log file.
    pub max_file_bytes: u64,
    /// Maximum number of entries retained in the in-memory ring buffer.
    pub ring_capacity: usize,
    /// Minimum severity captured by default.
    pub default_level: LogLevel,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            max_files: 20,
            max_file_bytes: 10 * 1024 * 1024,
            ring_capacity: 2_000,
            default_level: LogLevel::Info,
        }
    }
}

#[derive(Debug)]
struct BufferState {
    capacity: usize,
    entries: VecDeque<LogEntry>,
    subscribers: Vec<mpsc::Sender<LogEntry>>,
}

/// Thread-safe bounded ring buffer feeding the live Host console UI.
#[derive(Debug, Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<BufferState>>,
}

impl LogBuffer {
    /// Creates an empty buffer retaining at most `capacity` entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Arc::new(Mutex::new(BufferState {
                capacity: cap,
                entries: VecDeque::with_capacity(cap.min(256)),
                subscribers: Vec::new(),
            })),
        }
    }

    /// Redacts, flattens, stores, and broadcasts a log entry to all live subscribers.
    pub fn push(&self, mut entry: LogEntry) {
        entry.target = flatten_newlines(&entry.target);
        entry.message = flatten_newlines(&redact_secrets(&entry.message));

        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        if state.entries.len() == state.capacity {
            state.entries.pop_front();
        }
        state.entries.push_back(entry.clone());
        state
            .subscribers
            .retain(|tx| tx.send(entry.clone()).is_ok());
    }

    /// Returns a cloned snapshot of stored entries matching `filter`.
    #[must_use]
    pub fn snapshot(&self, filter: &LogFilter) -> Vec<LogEntry> {
        let Ok(state) = self.inner.lock() else {
            return Vec::new();
        };
        state
            .entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .cloned()
            .collect()
    }

    /// Subscribes to newly pushed log entries in real time.
    #[must_use]
    pub fn subscribe(&self) -> mpsc::Receiver<LogEntry> {
        let (tx, rx) = mpsc::channel();
        if let Ok(mut state) = self.inner.lock() {
            state.subscribers.push(tx);
        }
        rx
    }

    /// Clears all buffered entries while keeping active subscribers connected.
    pub fn clear(&self) {
        if let Ok(mut state) = self.inner.lock() {
            state.entries.clear();
        }
    }

    /// Number of entries currently stored in the buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |s| s.entries.len())
    }

    /// Returns `true` when the buffer holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug)]
struct SinkState {
    logs_dir: PathBuf,
    current_path: PathBuf,
    current_bytes: u64,
    file: File,
    max_files: usize,
    max_file_bytes: u64,
}

impl SinkState {
    fn open(logs_dir: PathBuf, max_files: usize, max_file_bytes: u64) -> Result<Self, CoreError> {
        fs::create_dir_all(&logs_dir).map_err(|source| CoreError::Io {
            path: logs_dir.clone(),
            source,
        })?;
        let keep = max_files.max(1);
        let (current_path, file) = open_new_log_file(&logs_dir)?;
        let _ = prune_old_logs_in_dir(&logs_dir, keep)?;
        Ok(Self {
            logs_dir,
            current_path,
            current_bytes: 0,
            file,
            max_files: keep,
            max_file_bytes: max_file_bytes.max(128),
        })
    }

    fn write_line(&mut self, line: &str) {
        let line_bytes = u64::try_from(line.len() + 1).unwrap_or(u64::MAX);
        if self.current_bytes > 0
            && self.current_bytes.saturating_add(line_bytes) > self.max_file_bytes
            && let Ok((new_path, new_file)) = open_new_log_file(&self.logs_dir)
        {
            self.current_path = new_path;
            self.file = new_file;
            self.current_bytes = 0;
            let _ = prune_old_logs_in_dir(&self.logs_dir, self.max_files);
        }

        let mut buf = String::with_capacity(line.len() + 1);
        buf.push_str(line);
        buf.push('\n');
        if self.file.write_all(buf.as_bytes()).is_ok() {
            let _ = self.file.flush();
            self.current_bytes = self.current_bytes.saturating_add(line_bytes);
        }
    }
}

/// Handle returned when initializing logging; gives the UI access to logs and reports.
#[derive(Debug, Clone)]
pub struct LoggingHandle {
    logs_dir: PathBuf,
    sink: Arc<Mutex<SinkState>>,
    buffer: LogBuffer,
    max_files: usize,
}

impl LoggingHandle {
    /// Directory containing rotating log files.
    #[must_use]
    pub fn logs_dir(&self) -> &Path {
        &self.logs_dir
    }

    /// Path to the currently active log file.
    #[must_use]
    pub fn current_log_file(&self) -> PathBuf {
        self.sink
            .lock()
            .map_or_else(|_| self.logs_dir.clone(), |s| s.current_path.clone())
    }

    /// Shared live ring buffer feeding the console UI.
    #[must_use]
    pub const fn buffer(&self) -> &LogBuffer {
        &self.buffer
    }

    /// Deletes older log files beyond the configured retention cap.
    ///
    /// # Errors
    /// Returns [`CoreError::Io`] if the log directory cannot be read.
    pub fn prune_old_logs(&self) -> Result<usize, CoreError> {
        prune_old_logs_in_dir(&self.logs_dir, self.max_files)
    }

    /// Generates an anonymized plain-text bug report ready to copy or share.
    #[must_use]
    pub fn generate_bug_report(&self, extra_context: &str, tail_lines: usize) -> String {
        let mut report = String::new();
        let _ = writeln!(report, "{APP_NAME} Bug Report");
        let _ = writeln!(report, "Version: {APP_VERSION}");
        let _ = writeln!(report, "Author: {APP_AUTHOR}");
        let _ = writeln!(report, "License: {APP_LICENSE}");
        let _ = writeln!(
            report,
            "OS/Arch: {} / {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let _ = writeln!(
            report,
            "Logs Dir: {}",
            anonymize_user_paths(&self.logs_dir.display().to_string())
        );

        let trimmed_ctx = extra_context.trim();
        if !trimmed_ctx.is_empty() {
            let _ = writeln!(report, "\nContext:\n{trimmed_ctx}");
        }

        let entries = self.buffer.snapshot(&LogFilter::default());
        let start = entries.len().saturating_sub(tail_lines);
        let _ = writeln!(
            report,
            "\nRecent Log Tail ({} lines):",
            entries.len() - start
        );
        for entry in &entries[start..] {
            let _ = writeln!(report, "{}", entry.format_line());
        }

        anonymize_user_paths(&redact_secrets(&report))
    }
}

struct RedactingCaptureLayer {
    sink: Arc<Mutex<SinkState>>,
    buffer: LogBuffer,
}

impl<S: Subscriber> Layer<S> for RedactingCaptureLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);

        let meta = event.metadata();
        let entry = LogEntry {
            timestamp_unix_ms: now_unix_ms(),
            level: LogLevel::from(*meta.level()),
            target: meta.target().to_string(),
            message: redact_secrets(&flatten_newlines(&visitor.into_message())),
        };
        let line = entry.format_line();
        self.buffer.push(entry);
        if let Ok(mut sink) = self.sink.lock() {
            sink.write_line(&line);
        }
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl MessageVisitor {
    fn into_message(self) -> String {
        match (self.message, self.fields.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} {}", self.fields.join(" ")),
            (None, false) => self.fields.join(" "),
            (None, true) => String::new(),
        }
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(formatted);
        } else {
            self.fields.push(format!("{}={formatted}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

/// Builds a composable `tracing` subscriber capturing redacted single-line events into
/// a rotating log file and a live [`LogBuffer`].
///
/// # Errors
/// Returns [`CoreError::Io`] if the log directory or initial file cannot be created.
pub fn build_subscriber(
    paths: &AppPaths,
    config: LoggingConfig,
) -> Result<(impl Subscriber + Send + Sync, LoggingHandle), CoreError> {
    let logs_dir = paths.logs_dir();
    let keep = config.max_files.max(1);
    let sink_state = SinkState::open(logs_dir.clone(), keep, config.max_file_bytes)?;
    let sink = Arc::new(Mutex::new(sink_state));
    let buffer = LogBuffer::new(config.ring_capacity);

    let layer = RedactingCaptureLayer {
        sink: Arc::clone(&sink),
        buffer: buffer.clone(),
    };
    let subscriber = tracing_subscriber::registry()
        .with(config.default_level.to_level_filter())
        .with(layer);
    let handle = LoggingHandle {
        logs_dir,
        sink,
        buffer,
        max_files: keep,
    };
    Ok((subscriber, handle))
}

/// Installs the global `tracing` subscriber configured by `paths` and `config`.
///
/// # Errors
/// Returns [`CoreError`] if creating the log file fails or if a global subscriber
/// was already installed in this process.
pub fn init_logging(paths: &AppPaths, config: LoggingConfig) -> Result<LoggingHandle, CoreError> {
    let (subscriber, handle) = build_subscriber(paths, config)?;
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|_| CoreError::InvalidConfigValue("global tracing subscriber already set"))?;
    Ok(handle)
}

fn open_new_log_file(logs_dir: &Path) -> Result<(PathBuf, File), CoreError> {
    let ts = now_unix_ms();
    let pid = std::process::id();
    let seq = LOG_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = logs_dir.join(format!(
        "{LOG_FILE_PREFIX}{ts}-{pid}-{seq:04}{LOG_FILE_SUFFIX}"
    ));
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|source| CoreError::Io {
            path: path.clone(),
            source,
        })?;
    Ok((path, file))
}

/// Removes the oldest `rivals-revive-*.log` files so at most `max_files` remain.
fn prune_old_logs_in_dir(logs_dir: &Path, max_files: usize) -> Result<usize, CoreError> {
    let mut files: Vec<PathBuf> = fs::read_dir(logs_dir)
        .map_err(|source| CoreError::Io {
            path: logs_dir.to_path_buf(),
            source,
        })?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| {
                        name.starts_with(LOG_FILE_PREFIX) && name.ends_with(LOG_FILE_SUFFIX)
                    })
        })
        .collect();

    if files.len() <= max_files {
        return Ok(0);
    }

    // Sort lexicographically by filename so oldest timestamp/sequence entries come first.
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    let to_remove = files.len() - max_files;
    let mut removed = 0usize;
    for path in files.into_iter().take(to_remove) {
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

fn flatten_newlines(input: &str) -> String {
    if !input.contains(['\r', '\n']) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if matches!(ch, '\r' | '\n') {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = ch == ' ';
        }
    }
    out.trim().to_string()
}

fn anonymize_user_paths(input: &str) -> String {
    let mut result = input.to_string();
    for env_key in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(env_key) {
            let home_str = home.to_string_lossy();
            if home_str.len() >= 3 {
                result = result.replace(home_str.as_ref(), "<USER_HOME>");
            }
        }
    }
    result
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
