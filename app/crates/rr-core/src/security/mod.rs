//! Security and cryptography primitives for Rivals Revive.
//!
//! - [`password`]: Argon2id password hashing and constant-time PHC verification.
//! - [`dpapi`]: Windows DPAPI protection for the local master key.
//! - [`secret_box`]: Authenticated encryption (`ChaCha20-Poly1305`) and [`LocalSecretStore`].
//! - [`redact`]: Global log/error secret redactor and [`Redacted`] wrapper.
//! - [`acl`]: Restrictive NTFS ACLs (Windows) / POSIX `0700`/`0600` permissions (Linux).

pub mod acl;
pub mod dpapi;
pub mod password;
pub mod redact;
pub mod secret_box;

pub use acl::restrict_path_to_current_user;
pub use password::{
    Argon2Params, generate_session_password, hash_password, hash_password_with_params,
    verify_password,
};
pub use redact::{Redacted, redact_secrets};
pub use secret_box::{LocalSecretStore, MasterKey, decrypt_with_key, encrypt_with_key};
