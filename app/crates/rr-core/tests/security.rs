//! Integration tests for Argon2id hashing, DPAPI, AEAD encryption, secret redaction, and ACLs.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rr_core::{
    AppPaths, Argon2Params, CoreError, LocalSecretStore, MasterKey, Redacted, decrypt_with_key,
    encrypt_with_key, hash_password, hash_password_with_params, redact_secrets,
    restrict_path_to_current_user, verify_password,
};
use serde::{Deserialize, Serialize};

type TestResult = Result<(), Box<dyn Error>>;

static SEC_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let id = SEC_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("rr-sec-test-{label}-{pid}-{id}"));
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BanEntry {
    ea_account_id: u64,
    reason: String,
}

#[test]
fn argon2id_hash_and_verify_fast_and_unique_salts() -> TestResult {
    let params = Argon2Params::fast_for_tests();
    let h1 = hash_password_with_params("CorrectHorseBattery", params)?;
    let h2 = hash_password_with_params("CorrectHorseBattery", params)?;

    assert!(h1.starts_with("$argon2id$v=19$m=4096,t=1,p=1$"));
    assert_ne!(h1, h2, "each hash must use a unique CSPRNG salt");
    assert!(verify_password("CorrectHorseBattery", &h1)?);
    assert!(!verify_password("WrongPassword", &h1)?);

    assert!(matches!(
        verify_password("pw", "not-a-phc-string"),
        Err(CoreError::InvalidHashFormat)
    ));
    assert!(matches!(
        verify_password("pw", "$bcrypt$v=19$m=4096,t=1,p=1$aaaa$bbbb"),
        Err(CoreError::InvalidHashFormat)
    ));
    Ok(())
}

#[test]
fn argon2id_desktop_default_params_roundtrip() -> TestResult {
    let hashed = hash_password("RivalsRevive!2026")?;
    assert!(hashed.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    assert!(verify_password("RivalsRevive!2026", &hashed)?);
    assert!(!verify_password("RivalsRevive!2025", &hashed)?);
    Ok(())
}

#[test]
fn aead_encrypt_decrypt_tamper_and_aad_binding() -> TestResult {
    let key = MasterKey::generate()?;
    let other_key = MasterKey::generate()?;
    let secret = b"ea_session_secret_value";

    assert_eq!(format!("{key:?}"), "MasterKey([REDACTED])");
    let wrapped = Redacted::new("top-secret");
    assert_eq!(format!("{wrapped:?}"), "[REDACTED]");
    assert_eq!(format!("{wrapped}"), "[REDACTED]");
    assert_eq!(*wrapped.expose(), "top-secret");

    let sealed = encrypt_with_key(&key, secret, b"banlist:v1")?;
    assert!(!sealed.windows(secret.len()).any(|w| w == secret));

    let opened = decrypt_with_key(&key, &sealed, b"banlist:v1")?;
    assert_eq!(opened.as_slice(), secret);

    assert!(matches!(
        decrypt_with_key(&key, &sealed, b"other-context"),
        Err(CoreError::DecryptionFailed)
    ));
    assert!(matches!(
        decrypt_with_key(&other_key, &sealed, b"banlist:v1"),
        Err(CoreError::DecryptionFailed)
    ));

    let mut tampered = sealed.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xFF;
    }
    assert!(matches!(
        decrypt_with_key(&key, &tampered, b"banlist:v1"),
        Err(CoreError::DecryptionFailed)
    ));
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_dpapi_roundtrip_and_tamper_detection() -> TestResult {
    use rr_core::security::dpapi::{dpapi_protect, dpapi_unprotect};

    let plaintext = b"dpapi-master-key-test-payload-32";
    let protected = dpapi_protect(plaintext)?;
    assert_ne!(protected.as_slice(), plaintext);

    let restored = dpapi_unprotect(&protected)?;
    assert_eq!(restored.as_slice(), plaintext);

    let mut tampered = protected;
    if let Some(byte) = tampered.last_mut() {
        *byte ^= 0x55;
    }
    assert!(matches!(
        dpapi_unprotect(&tampered),
        Err(CoreError::DecryptionFailed)
    ));
    Ok(())
}

#[test]
fn local_secret_store_persists_across_reopen_and_writes_atomically() -> TestResult {
    let tmp = TestDir::new("store")?;
    let paths = AppPaths::from_root(tmp.path());
    let sample = BanEntry {
        ea_account_id: 1_006_431_274_704,
        reason: "ramming in lobby".to_string(),
    };

    let sealed = {
        let store = LocalSecretStore::open(&paths)?;
        store.seal_json("banlist", &sample)?
    };

    // Reopen a brand new store instance and decrypt using persisted master key.
    let reopened = LocalSecretStore::open(&paths)?;
    let restored: BanEntry = reopened.unseal_json("banlist", &sealed)?;
    assert_eq!(restored, sample);

    let secret_file = paths.data_dir().join("bans.sec");
    reopened.write_secret_file(&secret_file, "bans-file", b"secret-ban-blob")?;
    let loaded = reopened.read_secret_file(&secret_file, "bans-file")?;
    assert_eq!(loaded.as_slice(), b"secret-ban-blob");

    let mut tmp_files = 0usize;
    for entry in fs::read_dir(paths.data_dir())? {
        if entry?.file_name().to_string_lossy().ends_with(".tmp") {
            tmp_files += 1;
        }
    }
    assert_eq!(tmp_files, 0);
    Ok(())
}

#[test]
fn redact_secrets_masks_all_sensitive_patterns_and_preserves_safe_logs() {
    let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature_part_xyz";
    let raw = format!(
        "login EAAuthCode=QU_SECRET_999 EALaunchUserAuthToken={jwt} token=AT1:abc:12345:xyz \
         Authorization: Bearer verysecretbearer {{\"password\":\"hunter2\",\"host_token\":\"ht_abc\"}} \
         -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    );

    let scrubbed = redact_secrets(&raw);
    assert!(!scrubbed.contains("QU_SECRET_999"));
    assert!(!scrubbed.contains("signature_part_xyz"));
    assert!(!scrubbed.contains("AT1:abc:12345:xyz"));
    assert!(!scrubbed.contains("verysecretbearer"));
    assert!(!scrubbed.contains("hunter2"));
    assert!(!scrubbed.contains("ht_abc"));
    assert!(!scrubbed.contains("MIIEowIBAAKCAQEA"));
    assert!(scrubbed.contains("[REDACTED]"));
    assert!(scrubbed.contains("[REDACTED_PRIVATE_KEY]"));

    let safe = "server started name=RedviewEU players=3/6 ping_ms=24";
    assert_eq!(redact_secrets(safe), safe);
}

#[test]
fn restrict_path_to_current_user_succeeds_on_dir_and_file() -> TestResult {
    let tmp = TestDir::new("acl")?;
    let pki = tmp.path().join("pki");
    fs::create_dir_all(&pki)?;
    restrict_path_to_current_user(&pki)?;

    let key_file = pki.join("test.key");
    fs::write(&key_file, b"local-key-bytes")?;
    restrict_path_to_current_user(&key_file)?;

    assert_eq!(fs::read(&key_file)?, b"local-key-bytes");
    Ok(())
}
