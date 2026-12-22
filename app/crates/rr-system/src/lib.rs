//! Windows OS integration layer: safe `hosts` management, Defender Firewall
//! rules, EA App / career save / DLC discovery, single-instance guard,
//! UAC / Built-in Administrator support, and auto-updater.

#[cfg(test)]
mod tests {
    #[test]
    fn system_core_links() {
        assert_eq!(rr_core::APP_NAME, "Rivals Revive");
    }
}
