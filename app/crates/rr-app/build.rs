//! Build script embedding Concept A icon, version metadata, author (`EBONIGHTfr`),
//! and Windows 10/11 `HiDPI` manifest into `rr-app.exe`.

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=../../assets/icons/rivals-revive.ico");

    #[cfg(target_os = "windows")]
    embed_windows_resources();
}

#[cfg(target_os = "windows")]
fn embed_windows_resources() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/icons/rivals-revive.ico")
        .set_manifest_file("app.manifest")
        .set("ProductName", "Rivals Revive")
        .set(
            "FileDescription",
            "Rivals Revive — Need for Speed Rivals multiplayer launcher",
        )
        .set("CompanyName", "EBONIGHTfr")
        .set("OriginalFilename", "rr-app.exe")
        .set("LegalCopyright", "MPL-2.0 — EBONIGHTfr");

    if let Err(err) = res.compile() {
        eprintln!("winresource failed to embed Windows resources: {err}");
        std::process::exit(1);
    }
}
