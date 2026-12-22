//! Shared helpers and `fake_game` simulator for end-to-end tests.

/// Placeholder helper proving all workspace crates link together cleanly.
#[must_use]
pub fn workspace_summary() -> String {
    format!(
        "{} ({}, API {})",
        rr_server::banner(),
        rr_core::APP_AUTHOR,
        rr_api_types::API_VERSION,
    )
}
