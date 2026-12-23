//! Integration tests for [`rr_system::updater`]: `SemVer` ordering, strict
//! notify-once-per-version rule, SHA-256 verification, mock GitHub Releases API
//! download/reject flow, and Built-in Admin-safe atomic self-replacement.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_core::{AppConfig, AppPaths, UpdatesConfig};
use rr_system::{
    ReleaseInfo, SemVer, SystemError, UpdateCheckMode, UpdateCheckOutcome, UpdaterClient,
    UpdaterConfig, apply_staged_binary, backup_exe_path, cleanup_previous_update_backup,
    compute_sha256_hex, evaluate_update_decision, parse_sha256_from_sums, verify_sha256_bytes,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-upd-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_release(version: &str) -> Result<ReleaseInfo, Box<dyn Error>> {
    Ok(ReleaseInfo {
        version: SemVer::parse(version)?,
        tag_name: format!("v{version}"),
        release_url: "https://github.com/EBONIGHTfr/Rivals-Revive/releases/tag/v0.2.0".to_owned(),
        notes: "Bug fixes".to_owned(),
        asset_name: "rivals-revive-windows-x64.exe".to_owned(),
        download_url: "https://example.com/rivals-revive-windows-x64.exe".to_owned(),
        asset_size: 128,
        sha256_hex: None,
    })
}

#[test]
fn semver_parsing_and_ordering_handles_v_prefix_and_prereleases() -> TestResult {
    let v010 = SemVer::parse("0.1.0")?;
    let v020_alpha = SemVer::parse("v0.2.0-alpha.1")?;
    let v020_beta2 = SemVer::parse("V0.2.0-beta.2")?;
    let v020_beta10 = SemVer::parse("0.2.0-beta.10+build.9")?;
    let v020 = SemVer::parse("0.2.0")?;

    assert!(v010 < v020_alpha);
    assert!(v020_alpha < v020_beta2);
    assert!(v020_beta2 < v020_beta10);
    assert!(v020_beta10 < v020);
    assert_eq!(v020.to_string(), "0.2.0");
    assert!(SemVer::parse("not-a-version").is_err());
    Ok(())
}

#[test]
fn notify_once_rule_persists_last_notified_version_and_never_renotifies_automatically() -> TestResult
{
    let current = SemVer::parse("0.1.0")?;
    let mut cfg = UpdatesConfig::default();

    // 1st automatic check for 0.2.0 -> notifies once and persists version.
    let first = evaluate_update_decision(
        &current,
        sample_release("0.2.0")?,
        UpdateCheckMode::Automatic,
        &mut cfg,
    );
    assert!(matches!(
        first,
        UpdateCheckOutcome::UpdateAvailable {
            should_notify_banner: true,
            ..
        }
    ));
    assert_eq!(cfg.last_notified_version.as_deref(), Some("0.2.0"));

    // 2nd automatic check for 0.2.0 -> silenced permanently.
    let second = evaluate_update_decision(
        &current,
        sample_release("0.2.0")?,
        UpdateCheckMode::Automatic,
        &mut cfg,
    );
    assert!(matches!(
        second,
        UpdateCheckOutcome::AlreadyNotifiedSilenced { .. }
    ));

    // Manual check for 0.2.0 -> still visible so the user can install on demand.
    let manual = evaluate_update_decision(
        &current,
        sample_release("0.2.0")?,
        UpdateCheckMode::Manual,
        &mut cfg,
    );
    assert!(matches!(manual, UpdateCheckOutcome::UpdateAvailable { .. }));

    // Newer version 0.3.0 -> notifies once again.
    let next = evaluate_update_decision(
        &current,
        sample_release("0.3.0")?,
        UpdateCheckMode::Automatic,
        &mut cfg,
    );
    assert!(matches!(
        next,
        UpdateCheckOutcome::UpdateAvailable {
            should_notify_banner: true,
            ..
        }
    ));
    assert_eq!(cfg.last_notified_version.as_deref(), Some("0.3.0"));

    // Disabled automatic checks skip immediately.
    cfg.auto_check = false;
    let skipped = evaluate_update_decision(
        &current,
        sample_release("0.4.0")?,
        UpdateCheckMode::Automatic,
        &mut cfg,
    );
    assert_eq!(skipped, UpdateCheckOutcome::SkippedAutoDisabled);
    Ok(())
}

#[test]
fn sha256_parser_and_constant_time_verifier_detect_tampering() -> TestResult {
    let payload = b"rivals-revive-binary-v0.2.0";
    let digest = compute_sha256_hex(payload);

    let sums = format!(
        "# checksums\n\
         aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.bin\n\
         {digest} *rivals-revive-windows-x64.exe\n"
    );
    assert_eq!(
        parse_sha256_from_sums(&sums, "rivals-revive-windows-x64.exe").as_deref(),
        Some(digest.as_str())
    );
    assert_eq!(
        parse_sha256_from_sums(&digest, "rivals-revive-windows-x64.exe").as_deref(),
        Some(digest.as_str())
    );

    verify_sha256_bytes(payload, &digest)?;
    assert!(matches!(
        verify_sha256_bytes(b"tampered-bytes", &digest),
        Err(SystemError::UpdateChecksumMismatch { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn updater_client_checks_downloads_verifies_and_rejects_tampered_release() -> TestResult {
    assert!(
        UpdaterClient::new(&UpdaterConfig {
            release_api_url: "http://api.github.com/repos/foo/bar/releases/latest".to_owned(),
            ..UpdaterConfig::default()
        })
        .is_err()
    );

    let bin_bytes = b"NEW_EXE_PAYLOAD_V020".to_vec();
    let good_sha = compute_sha256_hex(&bin_bytes);
    let hits = Arc::new(AtomicU64::new(0));
    let hits_srv = Arc::clone(&hits);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let base_srv = base_url.clone();
    let sha_srv = good_sha.clone();
    let bin_srv = bin_bytes.clone();

    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits_c = Arc::clone(&hits_srv);
            let base_c = base_srv.clone();
            let sha_c = sha_srv.clone();
            let bin_c = bin_srv.clone();
            tokio::spawn(async move {
                let _ = serve_mock(stream, hits_c, &base_c, &sha_c, &bin_c).await;
            });
        }
    });

    let tmp = TempDir::new("mock-update")?;
    let paths = AppPaths::from_root(tmp.0.clone());
    paths.ensure_dirs()?;
    let client = UpdaterClient::new(&UpdaterConfig::local_test(format!(
        "{base_url}/releases/latest"
    )))?;

    // auto_check = false must issue ZERO HTTP requests.
    let mut cfg = AppConfig::default();
    cfg.updates.auto_check = false;
    let skipped = client
        .check_for_updates(
            &SemVer::parse("0.1.0")?,
            UpdateCheckMode::Automatic,
            &mut cfg,
            Some(&paths),
        )
        .await?;
    assert_eq!(skipped, UpdateCheckOutcome::SkippedAutoDisabled);
    assert_eq!(hits.load(Ordering::Relaxed), 0);

    // Enable auto_check -> first check notifies and persists config.
    cfg.updates.auto_check = true;
    let outcome = client
        .check_for_updates(
            &SemVer::parse("0.1.0")?,
            UpdateCheckMode::Automatic,
            &mut cfg,
            Some(&paths),
        )
        .await?;
    let release = match outcome {
        UpdateCheckOutcome::UpdateAvailable {
            release,
            should_notify_banner: true,
        } => release,
        other => return Err(format!("expected UpdateAvailable, got {other:?}").into()),
    };
    let reloaded = AppConfig::load(&paths)?.config;
    assert_eq!(
        reloaded.updates.last_notified_version.as_deref(),
        Some("0.2.0")
    );

    // Valid download + SHA-256 verification succeeds.
    let staging = tmp.0.join("staging");
    let verified = client.download_and_verify(&release, &staging).await?;
    assert_eq!(fs::read(&verified)?, bin_bytes);

    // Tampered expected checksum rejects and discards `.part` file.
    let mut bad_release = release.clone();
    bad_release.sha256_hex = Some("0".repeat(64));
    let bad_res = client.download_and_verify(&bad_release, &staging).await;
    assert!(matches!(
        bad_res,
        Err(SystemError::UpdateChecksumMismatch { .. })
    ));
    assert!(!staging.join("update-0.2.0.part").exists());

    server_task.abort();
    Ok(())
}

#[test]
fn atomic_self_replace_swaps_binary_and_cleans_up_old_backup() -> TestResult {
    let tmp = TempDir::new("replace")?;
    let current_exe = tmp.0.join("rr-app.exe");
    let staged_exe = tmp.0.join("update-0.2.0.verified");
    fs::write(&current_exe, b"OLD_BINARY_010")?;
    fs::write(&staged_exe, b"NEW_BINARY_020")?;

    let backup = apply_staged_binary(&current_exe, &staged_exe)?;
    assert_eq!(backup, backup_exe_path(&current_exe));
    assert_eq!(fs::read(&current_exe)?, b"NEW_BINARY_020");
    assert_eq!(fs::read(&backup)?, b"OLD_BINARY_010");

    assert!(cleanup_previous_update_backup(&current_exe));
    assert!(!backup.exists());
    Ok(())
}

async fn serve_mock(
    mut stream: TcpStream,
    hits: Arc<AtomicU64>,
    base_url: &str,
    sha_hex: &str,
    bin_bytes: &[u8],
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("");
    hits.fetch_add(1, Ordering::Relaxed);

    let (content_type, body): (&str, Vec<u8>) = match path {
        "/releases/latest" => {
            let json = format!(
                r#"{{
                    "tag_name": "v0.2.0",
                    "html_url": "{base_url}/releases/v0.2.0",
                    "body": "Release notes",
                    "draft": false,
                    "assets": [
                        {{
                            "name": "rivals-revive-windows-x64.exe",
                            "browser_download_url": "{base_url}/assets/app.exe",
                            "size": {}
                        }},
                        {{
                            "name": "SHA256SUMS.txt",
                            "browser_download_url": "{base_url}/assets/SHA256SUMS.txt",
                            "size": 100
                        }}
                    ]
                }}"#,
                bin_bytes.len()
            );
            ("application/json", json.into_bytes())
        }
        "/assets/SHA256SUMS.txt" => (
            "text/plain",
            format!("{sha_hex}  rivals-revive-windows-x64.exe\n").into_bytes(),
        ),
        "/assets/app.exe" => ("application/octet-stream", bin_bytes.to_vec()),
        _ => ("text/plain", b"not found".to_vec()),
    };

    let status = if body == b"not found" {
        "404 Not Found"
    } else {
        "200 OK"
    };
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    Ok(())
}
