//! Gives the crate an `OUT_DIR`, where `tauri::include_image!` puts the decoded tray icon.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
