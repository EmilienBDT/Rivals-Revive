//! Integration tests for structured redacted logging, rotation, concurrency, and bug reports.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use rr_core::{
    AppPaths, LogBuffer, LogEntry, LogFilter, LogLevel, LoggingConfig, build_subscriber,
};

type TestResult = Result<(), Box<dyn Error>>;

static LOG_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let id = LOG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("rr-log-test-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn logging_writes_redacted_single_lines_to_file_and_ring_buffer() -> TestResult {
    let tmp = TestDir::new("redact")?;
    let paths = AppPaths::from_root(tmp.path());
    let (subscriber, handle) = build_subscriber(&paths, LoggingConfig::default())?;
    let rx = handle.buffer().subscribe();

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            target: "rr_server::auth",
            password = "super-secret-password",
            "login attempt\nsecond line EAAuthCode=EA_SECRET_123 token=AT1:aa:bb:cc"
        );
    });

    let file_contents = fs::read_to_string(handle.current_log_file())?;
    assert_eq!(file_contents.lines().count(), 1);
    assert!(!file_contents.contains("super-secret-password"));
    assert!(!file_contents.contains("EA_SECRET_123"));
    assert!(!file_contents.contains("AT1:aa:bb:cc"));
    assert!(file_contents.contains("[REDACTED]"));
    assert!(file_contents.contains("second line"));

    let live = rx.try_recv()?;
    assert_eq!(live.level, LogLevel::Info);
    assert_eq!(live.target, "rr_server::auth");
    assert!(!live.message.contains('\n'));
    assert!(!live.message.contains("super-secret-password"));

    let snap = handle.buffer().snapshot(&LogFilter::default());
    assert_eq!(snap.len(), 1);
    Ok(())
}

#[test]
fn log_rotation_prunes_excess_files_and_rolls_over_on_size() -> TestResult {
    let tmp = TestDir::new("rotate")?;
    let paths = AppPaths::from_root(tmp.path());
    fs::create_dir_all(paths.logs_dir())?;

    // Seed 8 older log files before initializing logging with max_files = 4.
    for i in 0..8 {
        let old = paths
            .logs_dir()
            .join(format!("rivals-revive-100000000000{i}-1-000{i}.log"));
        fs::write(old, "old entry\n")?;
    }

    let cfg = LoggingConfig {
        max_files: 4,
        max_file_bytes: 256,
        ring_capacity: 50,
        default_level: LogLevel::Info,
    };
    let (subscriber, handle) = build_subscriber(&paths, cfg)?;

    let count_logs = || -> Result<usize, std::io::Error> {
        let mut n = 0usize;
        for entry in fs::read_dir(paths.logs_dir())? {
            let name = entry?.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("rivals-revive-") && s.ends_with(".log") {
                n += 1;
            }
        }
        Ok(n)
    };

    assert_eq!(count_logs()?, 4);

    let first_file = handle.current_log_file();
    tracing::subscriber::with_default(subscriber, || {
        for i in 0..20 {
            tracing::info!(
                "rotation probe #{i}: payload padding to trigger file size rollover quickly"
            );
        }
    });

    assert_ne!(handle.current_log_file(), first_file);
    assert!(count_logs()? <= 4);
    Ok(())
}

#[test]
fn concurrent_threads_produce_whole_uninterleaved_lines() -> TestResult {
    let tmp = TestDir::new("threads")?;
    let paths = AppPaths::from_root(tmp.path());
    let cfg = LoggingConfig {
        max_files: 5,
        max_file_bytes: 1024 * 1024,
        ring_capacity: 500,
        default_level: LogLevel::Info,
    };
    let (subscriber, handle) = build_subscriber(&paths, cfg)?;
    let dispatch = tracing::Dispatch::new(subscriber);

    let mut workers = Vec::new();
    for t in 0..8 {
        let d = dispatch.clone();
        workers.push(thread::spawn(move || {
            tracing::dispatcher::with_default(&d, || {
                for i in 0..20 {
                    tracing::info!("worker={t} seq={i} marker=WHOLE_LINE_OK");
                }
            });
        }));
    }
    for w in workers {
        if w.join().is_err() {
            return Err("worker thread panicked".into());
        }
    }

    let content = fs::read_to_string(handle.current_log_file())?;
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 160);
    for line in lines {
        assert!(line.starts_with('['));
        assert!(line.ends_with("marker=WHOLE_LINE_OK"));
    }
    Ok(())
}

#[test]
fn log_filter_and_bounded_ring_buffer() {
    let buf = LogBuffer::new(5);
    for i in 0..12 {
        buf.push(LogEntry {
            timestamp_unix_ms: i,
            level: if i % 2 == 0 {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            target: if i % 3 == 0 {
                "rr_server::lobby".to_string()
            } else {
                "rr_client::worker".to_string()
            },
            message: format!("event number {i} PingCheck"),
        });
    }

    assert_eq!(buf.len(), 5);
    let warn_filter = LogFilter {
        min_level: Some(LogLevel::Warn),
        target_prefix: Some("rr_client".to_string()),
        search: Some("pingcheck".to_string()),
    };
    let filtered = buf.snapshot(&warn_filter);
    assert_ne!(filtered, []);
    for entry in filtered {
        assert!(entry.level >= LogLevel::Warn);
        assert!(entry.target.starts_with("rr_client"));
    }

    buf.clear();
    assert!(buf.is_empty());
}

#[test]
fn bug_report_is_anonymized_and_contains_metadata_and_tail() -> TestResult {
    let tmp = TestDir::new("report")?;
    let paths = AppPaths::from_root(tmp.path());
    let (subscriber, handle) = build_subscriber(&paths, LoggingConfig::default())?;

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!("first event");
        tracing::warn!("second event with password=my_secret_pw");
    });

    let report = handle.generate_bug_report(
        "Could not join server Authorization: Bearer bearer_tok_999",
        10,
    );
    assert!(report.contains("Rivals Revive Bug Report"));
    assert!(report.contains("EBONIGHTfr"));
    assert!(report.contains("MPL-2.0"));
    assert!(report.contains(std::env::consts::OS));
    assert!(report.contains("first event"));
    assert!(report.contains("second event"));
    assert!(!report.contains("my_secret_pw"));
    assert!(!report.contains("bearer_tok_999"));
    assert!(report.contains("[REDACTED]"));

    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let home_str = home.to_string_lossy();
        if home_str.len() >= 3 {
            assert!(!report.contains(home_str.as_ref()));
        }
    }
    Ok(())
}
