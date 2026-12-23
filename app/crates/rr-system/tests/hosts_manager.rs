//! Unit and integration tests for [`rr_system::HostsManager`].

use std::error::Error;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rr_system::{
    HostsEncoding, HostsManager, MANAGED_BLOCK_END, MANAGED_BLOCK_START, MAX_HOSTS_BACKUPS,
    REDIRECTOR_HOSTNAME, SystemError, decode_hosts_bytes, validate_hostname,
};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-hosts-{label}-{}-{nanos}-{seq}",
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

#[test]
fn creates_hosts_file_when_missing_and_verifies_redirect() -> TestResult {
    let tmp = TempDir::new("missing")?;
    let hosts_path = tmp.0.join("etc").join("hosts");
    let backup_dir = tmp.0.join("backups");
    let mgr = HostsManager::with_paths(hosts_path.clone(), backup_dir, false);

    let before = mgr.inspect(Ipv4Addr::LOCALHOST)?;
    assert!(!before.file_exists);
    assert!(!before.active);

    let after = mgr.enable_local_redirect()?;
    assert!(after.file_exists);
    assert!(after.active);
    assert_eq!(after.effective_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(after.foreign_conflicts, []);
    assert_eq!(after.managed_entries.len(), 1);

    let content = fs::read_to_string(&hosts_path)?;
    assert!(content.contains(MANAGED_BLOCK_START));
    assert!(content.contains(&format!("127.0.0.1 {REDIRECTOR_HOSTNAME}")));
    assert!(content.contains(MANAGED_BLOCK_END));
    Ok(())
}

#[test]
fn preserves_utf8_utf8_bom_and_windows1252_encodings_and_comments() -> TestResult {
    let tmp = TempDir::new("encodings")?;
    let backup_dir = tmp.0.join("backups");

    // 1. UTF-8 (LF)
    let utf8_path = tmp.0.join("hosts_utf8");
    let utf8_content = "# Café & sécurité\n127.0.0.1 localhost\n";
    fs::write(&utf8_path, utf8_content.as_bytes())?;
    let utf8_mgr = HostsManager::with_paths(utf8_path.clone(), backup_dir.clone(), false);
    let _ = utf8_mgr.enable_local_redirect()?;
    let (decoded, enc) = decode_hosts_bytes(&fs::read(&utf8_path)?);
    assert_eq!(enc, HostsEncoding::Utf8);
    assert!(decoded.contains("# Café & sécurité"));
    assert!(!decoded.contains("\r\n"));

    // 2. UTF-8 with BOM (CRLF)
    let bom_path = tmp.0.join("hosts_bom");
    let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_bytes.extend_from_slice("# Entrée UTF-8 BOM\r\n127.0.0.1 localhost\r\n".as_bytes());
    fs::write(&bom_path, &bom_bytes)?;
    let bom_mgr = HostsManager::with_paths(bom_path.clone(), backup_dir.clone(), false);
    let _ = bom_mgr.enable_local_redirect()?;
    let raw_bom = fs::read(&bom_path)?;
    assert!(raw_bom.starts_with(&[0xEF, 0xBB, 0xBF]));
    let (decoded_bom, enc_bom) = decode_hosts_bytes(&raw_bom);
    assert_eq!(enc_bom, HostsEncoding::Utf8Bom);
    assert!(decoded_bom.contains("# Entrée UTF-8 BOM\r\n"));

    // 3. Windows-1252 (ANSI): 0xE9 = 'é', 0x80 = '€'
    let ansi_path = tmp.0.join("hosts_ansi");
    let mut ansi_bytes = Vec::from(b"# R\xe9seau priv\x80\r\n127.0.0.1 localhost\r\n".as_slice());
    fs::write(&ansi_path, &ansi_bytes)?;
    let ansi_mgr = HostsManager::with_paths(ansi_path.clone(), backup_dir, false);
    let _ = ansi_mgr.enable_local_redirect()?;
    let raw_ansi = fs::read(&ansi_path)?;
    assert!(std::str::from_utf8(&raw_ansi).is_err());
    assert!(raw_ansi.windows(10).any(|w| w == b"R\xe9seau pri"));
    assert!(raw_ansi.contains(&0x80));
    ansi_bytes.clear();
    let (decoded_ansi, enc_ansi) = decode_hosts_bytes(&raw_ansi);
    assert_eq!(enc_ansi, HostsEncoding::Windows1252);
    assert!(decoded_ansi.contains("127.0.0.1 gosredirector.ea.com"));
    Ok(())
}

#[test]
fn cleans_duplicate_foreign_and_shared_hostname_lines_to_prevent_first_line_conflict() -> TestResult
{
    let tmp = TempDir::new("conflicts")?;
    let hosts_path = tmp.0.join("hosts");
    let backup_dir = tmp.0.join("backups");
    let dirty = concat!(
        "# Existing user hosts\r\n",
        "26.11.40.7 gosredirector.ea.com\r\n",
        "127.0.0.1 localhost GOSREDIRECTOR.EA.COM # keep localhost\r\n",
        "192.168.1.50 gosredirector.ea.com # stale lan\r\n",
        "# commented gosredirector.ea.com stays untouched\r\n",
    );
    fs::write(&hosts_path, dirty.as_bytes())?;

    let mgr = HostsManager::with_paths(hosts_path.clone(), backup_dir, false);
    let before = mgr.inspect(Ipv4Addr::LOCALHOST)?;
    assert!(!before.active);
    assert_eq!(before.effective_ip.as_deref(), Some("26.11.40.7"));
    assert_eq!(before.foreign_conflicts.len(), 3);

    let after = mgr.enable_local_redirect()?;
    assert!(after.active);
    assert_eq!(after.effective_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(after.foreign_conflicts, []);

    let updated = fs::read_to_string(&hosts_path)?;
    assert!(!updated.contains("26.11.40.7"));
    assert!(!updated.contains("192.168.1.50"));
    assert!(updated.contains("127.0.0.1 localhost # keep localhost"));
    assert!(updated.contains("# commented gosredirector.ea.com stays untouched"));
    Ok(())
}

#[test]
fn rotates_backups_keeping_only_five_newest_and_restores_latest() -> TestResult {
    let tmp = TempDir::new("backups")?;
    let hosts_path = tmp.0.join("hosts");
    let backup_dir = tmp.0.join("backups");
    let mgr = HostsManager::with_paths(hosts_path.clone(), backup_dir, false);

    let mut last_written = String::new();
    for i in 0..7u8 {
        let content = format!("# revision {i}\r\n127.0.0.1 localhost\r\n");
        fs::write(&hosts_path, content.as_bytes())?;
        last_written = content;
        let _ = mgr.enable_local_redirect()?;
    }

    let backups = mgr.list_backups()?;
    assert_eq!(backups.len(), MAX_HOSTS_BACKUPS);

    let restored = mgr.restore_latest_backup()?;
    assert!(restored.is_some());
    assert_eq!(fs::read_to_string(&hosts_path)?, last_written);
    Ok(())
}

#[test]
fn rejects_hostname_injection_attempts() {
    for bad in [
        "",
        "   ",
        "gosredirector.ea.com\n0.0.0.0 bank.com",
        "gosredirector.ea.com # comment",
        "bad host.example",
        "-invalid.example",
        "invalid-.example",
        "has\0nul.example",
        "café.example",
    ] {
        let err = validate_hostname(bad);
        assert!(
            matches!(err, Err(SystemError::InvalidHostEntry(_))),
            "expected error for {bad:?}"
        );
    }
    assert_eq!(
        validate_hostname("GOSREDIRECTOR.EA.COM.").ok().as_deref(),
        Some("gosredirector.ea.com")
    );
}

#[test]
fn raii_guard_automatically_restores_hosts_on_drop() -> TestResult {
    let tmp = TempDir::new("guard")?;
    let hosts_path = tmp.0.join("hosts");
    let backup_dir = tmp.0.join("backups");
    fs::write(&hosts_path, "# keep me\r\n127.0.0.1 localhost\r\n")?;

    let mgr = HostsManager::with_paths(hosts_path.clone(), backup_dir, false);
    {
        let _guard = mgr.activate_guard(Ipv4Addr::LOCALHOST)?;
        let active = mgr.inspect(Ipv4Addr::LOCALHOST)?;
        assert!(active.active);
    }

    let restored = mgr.inspect(Ipv4Addr::LOCALHOST)?;
    assert!(!restored.active);
    assert_eq!(restored.managed_entries, []);
    let text = fs::read_to_string(&hosts_path)?;
    assert!(text.contains("# keep me"));
    assert!(text.contains("127.0.0.1 localhost"));
    assert!(!text.contains(MANAGED_BLOCK_START));
    Ok(())
}
