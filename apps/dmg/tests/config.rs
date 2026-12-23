//! Checks of `tauri.conf.json`: the same small, local-only app as on Linux, in one disk image.

use serde_json::{Value, json};

fn read(path: &str) -> Value {
    let text = std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR")))
        .expect("tauri.conf.json is readable");
    serde_json::from_str(&text).expect("tauri.conf.json is valid JSON")
}

#[test]
fn differs_from_linux_only_in_packaging_and_spaces() {
    let mut mac = read("tauri.conf.json");
    let mut linux = read("../dca/tauri.conf.json");
    // The picker opens on the space the person works in.
    let spaces = mac["app"]["windows"][1]
        .as_object_mut()
        .expect("picker")
        .remove("visibleOnAllWorkspaces");
    assert_eq!(spaces, Some(json!(true)));
    for config in [&mut mac, &mut linux] {
        config.as_object_mut().expect("object").remove("bundle");
    }
    assert_eq!(mac, linux);
}

#[test]
fn bundles_a_disk_image_without_a_developer_account() {
    let config = read("tauri.conf.json");
    assert_eq!(config["bundle"]["targets"], json!(["dmg"]));
    // `-` is an ad-hoc signature: it names no one, and Apple silicon starts nothing without it.
    assert_eq!(config["bundle"]["macOS"]["signingIdentity"], "-");
}
