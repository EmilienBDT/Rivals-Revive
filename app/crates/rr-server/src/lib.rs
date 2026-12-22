//! Rivals Revive game server library (cross-platform Windows / Linux).
//!
//! Embedded by `rr-app` for local hosting on Windows and executed via the
//! headless `rr-server` binary on Ubuntu 24 (official public server with
//! `--relay-only` to hide the host's public IP).

/// Returns a short identity banner describing this server build.
#[must_use]
pub fn banner() -> String {
    format!(
        "{} server v{} (protocol v{}, {})",
        rr_core::APP_NAME,
        rr_core::APP_VERSION,
        rr_api_types::PROTOCOL_VERSION,
        rr_core::APP_LICENSE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_includes_version_and_protocol() {
        let text = banner();
        assert!(text.contains(rr_core::APP_NAME));
        assert!(text.contains(rr_core::APP_VERSION));
        assert!(text.contains("protocol v1"));
    }
}
