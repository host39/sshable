//! SSHable for Linux (`apps/dap/README.md`): the web app in a small Tauri 2 window, with the
//! shared setup from `packages/native`. The same binary is the askpass and known hosts helper of
//! its connections (ADR-001).

use sshable_native::{ConnectError, Connections};
use tauri::{Manager, RunEvent};

/// Given to the app when Start at Login launches it: start without showing the window.
const HIDDEN: &str = "--hidden";

fn main() {
    // Started by a master's `ssh`: answer it and exit, before any logging or window.
    if let Some(code) = sshable_native::helper() {
        std::process::exit(code);
    }
    sshable_native::logging();
    // Before anything is decrypted (ADR-002). A failure leaves dumps possible; say so and go on.
    if let Err(error) = sshable_native::harden() {
        tracing::warn!(error = %error, "native.process.harden-failed");
    }
    let app = tauri::Builder::default()
        // A second launch shows the running window instead of starting the app twice.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            sshable_native::show(app);
        }))
        // Start at Login (#21): an XDG autostart entry, off until the person turns it on.
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![HIDDEN]),
        ))
        .setup(|app| {
            match connections() {
                Ok(connections) => {
                    app.manage(connections);
                }
                Err(error) => tracing::error!(error = %error, "native.connections.failed"),
            }
            if !std::env::args().any(|arg| arg == HIDDEN) {
                sshable_native::show(app.handle());
            }
            Ok(())
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(app) => app,
        Err(error) => {
            tracing::error!(error = %error, "native.app.failed");
            std::process::exit(1);
        }
    };
    app.run(|app, event| {
        // Quitting closes every connection and removes every socket (#17).
        if let RunEvent::Exit = event
            && let Some(connections) = app.try_state::<Connections>()
        {
            connections.close();
        }
    });
}

fn connections() -> Result<Connections, Box<dyn std::error::Error>> {
    let runtime = Connections::runtime().ok_or("XDG_RUNTIME_DIR is not set")?;
    // Nothing enables a host until the window's commands arrive (#19), which hand in the store.
    Ok(Connections::new(
        &runtime,
        std::env::current_exe()?,
        |_: &str| Err(ConnectError::Locked),
    )?)
}
