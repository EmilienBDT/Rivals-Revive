//! End-to-end integration flow tests (`Host iroh <-> Worker <-> Join iroh`).

#[test]
fn workspace_crates_link_together() {
    let summary = rr_e2e::workspace_summary();
    assert!(summary.contains("Rivals Revive"));
    assert!(summary.contains("EBONIGHTfr"));
    assert!(summary.contains("API v1"));
}
