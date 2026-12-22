//! HTTPS client for the Cloudflare Worker directory (1-minute refresh and
//! heartbeat cycle) and authenticated host handshake over `iroh`.

#[cfg(test)]
mod tests {
    #[test]
    fn client_api_version_links() {
        assert_eq!(rr_api_types::API_VERSION, "v1");
        assert_eq!(rr_core::APP_AUTHOR, "EBONIGHTfr");
    }
}
