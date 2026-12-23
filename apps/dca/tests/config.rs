//! Checks of `tauri.conf.json` that keep SSHable a small, local-only window.

use serde_json::Value;

fn config() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tauri.conf.json"))
        .expect("tauri.conf.json is readable");
    serde_json::from_str(&text).expect("tauri.conf.json is valid JSON")
}

#[test]
fn opens_a_small_window_and_a_hidden_picker() {
    let config = config();
    let windows = config["app"]["windows"].as_array().expect("windows list");
    assert_eq!(windows.len(), 2);
    assert_eq!(windows[0]["label"], sshable_native::MAIN);
    assert!(windows[0]["width"].as_u64().expect("width") <= 480);
    // The quick secret picker (#26) waits hidden for its shortcut, above other windows.
    let picker = &windows[1];
    assert_eq!(picker["label"], sshable_native::PICKER);
    assert_eq!(picker["visible"], false);
    assert_eq!(picker["alwaysOnTop"], true);
    assert_eq!(picker["skipTaskbar"], true);
}

#[test]
fn content_policy_reaches_no_remote_origin() {
    let config = config();
    let policy = config["app"]["security"]["csp"]
        .as_object()
        .expect("csp object");
    for (directive, sources) in policy {
        let sources = sources.as_str().expect("csp sources");
        assert!(
            !sources.contains("http://") || directive == "connect-src",
            "{directive} allows a remote origin: {sources}"
        );
        assert!(!sources.contains("https://"), "{directive}: {sources}");
    }
    assert_eq!(
        policy["connect-src"], "'self' ipc: http://ipc.localhost",
        "the web view talks only to the app"
    );
}

#[test]
fn bundles_linux_packages_only() {
    let config = config();
    assert_eq!(
        config["bundle"]["targets"],
        serde_json::json!(["deb", "appimage"])
    );
}

#[test]
fn the_deb_needs_an_openssh_client_and_the_tray_library() {
    let config = config();
    // `KnownHostsCommand` arrived in OpenSSH 8.5 (ADR-001). The tray loads the AppIndicator
    // library at run time and aborts without it (#19).
    assert_eq!(
        config["bundle"]["linux"]["deb"]["depends"],
        serde_json::json!(["openssh-client (>= 1:8.5)", "libayatana-appindicator3-1"])
    );
}
