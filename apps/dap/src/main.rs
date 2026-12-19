//! SSHable for Linux (`apps/dap/README.md`): the web app in a small Tauri 2 window and a tray
//! icon, with the shared setup and commands from `packages/native`. The same binary is the
//! askpass and known hosts helper of its connections (ADR-001).

mod tray;

use sshable_native::{App, Cost};
use tauri::{Manager, RunEvent, WindowEvent};

use crate::tray::Tray;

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
        // Open Store, Export Store and Import Key pick files from Rust (`packages/native`).
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(sshable_native::handler())
        .setup(|app| {
            let paths = App::paths().ok_or("HOME or XDG_RUNTIME_DIR is not set")?;
            app.manage(App::new(paths, Cost::calibrated())?);
            let handle = app.handle().clone();
            let reading = handle.clone();
            sshable_native::watch_locks(
                move || reading.state::<App>().idle_lock(),
                move |trigger| {
                    tracing::info!(trigger = ?trigger, "dap.store.lock-triggered");
                    handle.state::<App>().lock();
                },
            );
            match tray::start(app.handle()) {
                Ok(()) => {
                    app.manage(Tray);
                }
                // Without a tray (no StatusNotifier host), closing the window quits.
                Err(error) => tracing::warn!(error = %error, "dap.tray.failed"),
            }
            if !std::env::args().any(|arg| arg == HIDDEN) {
                sshable_native::show(app.handle());
            }
            Ok(())
        })
        // With a tray, closing the window hides it; Quit is in the tray menu.
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && window.try_state::<Tray>().is_some()
            {
                api.prevent_close();
                if let Err(error) = window.hide() {
                    tracing::warn!(error = %error, "dap.window.hide-failed");
                }
            }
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
            && let Some(state) = app.try_state::<App>()
        {
            state.close();
        }
    });
}
