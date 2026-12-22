//! Need for Speed Rivals protocol layer: TDF (Heat2), Fire2 framing, Blaze
//! components, TLS 1.1 OTG3 certificate generation/termination, `QoS`, `ByteVault`,
//! DLC entitlements, and Autolog/SpeedWalls.

#[cfg(test)]
mod tests {
    #[test]
    fn core_dependency_links() {
        assert_eq!(rr_core::APP_NAME, "Rivals Revive");
    }
}
