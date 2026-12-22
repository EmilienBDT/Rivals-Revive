//! Build script preparing Windows resources and manifest embedding for `rr-app`.

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=../../assets/icons/rivals-revive.ico");
}
