//! SSHable for Linux (`apps/dap/README.md`): the web app in a small Tauri 2 window and a tray
//! icon, with the shared setup and commands from `packages/native`. The same binary is the
//! askpass and known hosts helper of its connections (ADR-001).

mod shortcuts;
mod tray;

use sshable_native::{App, Cost, Hid, PICKER, SystemBoard};
use tauri::{Manager, RunEvent, Window, WindowEvent};

use crate::shortcuts::Action;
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
        // A second launch shows the running window instead of starting the app twice, or hands
        // over its `pick` or `repeat` command (#26).
        .plugin(tauri_plugin_single_instance::init(
            |app, args, _cwd| match args.get(1).and_then(|argument| Action::parse(argument)) {
                Some(action) => shortcuts::act(app, action),
                None => sshable_native::show(app),
            },
        ))
        // Quick secret shortcuts on X11 (#26); `shortcuts.rs` registers them.
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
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
            app.manage(App::new(
                paths,
                Cost::calibrated(),
                Box::new(SystemBoard::default()),
                Box::new(Hid::default()),
            )?);
            app.state::<App>().keys(shortcuts::bind(app.handle()));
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
            let command = std::env::args().nth(1);
            match command.as_deref().and_then(Action::parse) {
                Some(action) => shortcuts::act(app.handle(), action),
                None if command.as_deref() != Some(HIDDEN) => sshable_native::show(app.handle()),
                None => {}
            }
            Ok(())
        })
        // With a tray, closing the window hides it; Quit is in the tray menu. The picker hides
        // when it is closed or loses the focus.
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. }
                if window.label() == PICKER || window.try_state::<Tray>().is_some() =>
            {
                api.prevent_close();
                hide(window);
            }
            WindowEvent::Focused(false) if window.label() == PICKER => hide(window),
            _ => {}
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

fn hide(window: &Window) {
    if let Err(error) = window.hide() {
        tracing::warn!(error = %error, "dap.window.hide-failed");
    }
}
