//! The app around the window: plugins, the tray icon, the quick secret shortcuts, the lock triggers
//! and helper mode, the same for every desktop. Each app in `apps/` passes its own configuration.

mod shortcuts;
mod tray;

use async_signal::{Signal, Signals};
use futures_lite::StreamExt;
use tauri::{Context, Manager, RunEvent, Window, WindowEvent, Wry};

use crate::app::{App, PICKER, dismiss, handler};
use crate::clipboard::SystemBoard;
use crate::connect::helper;
use crate::fido::Hid;
use crate::harden::harden;
use crate::shell::shortcuts::Action;
use crate::shell::tray::Tray;
use crate::store::Cost;
use crate::triggers::{LockMonitor, watch_locks};
use crate::{logging, show};

/// Given to the app when Start at Login launches it: start without showing the window.
const HIDDEN: &str = "--hidden";

/// Runs the app until it quits. The same binary is the askpass and known hosts helper of its
/// connections (ADR-001), so nothing may run before this.
pub fn run(context: Context<Wry>) {
    // Started by a master's `ssh`: answer it and exit, before any logging or window.
    if let Some(code) = helper() {
        std::process::exit(code);
    }
    logging();
    // Before anything is decrypted (ADR-002). A failure leaves dumps possible; say so and go on.
    if let Err(error) = harden() {
        tracing::warn!(error = %error, "native.process.harden-failed");
    }
    let app = tauri::Builder::default()
        // A second launch shows the running window instead of starting the app twice, or hands
        // over its `pick` or `repeat` command (#26).
        .plugin(tauri_plugin_single_instance::init(
            |app, args, _cwd| match args.get(1).and_then(|argument| Action::parse(argument)) {
                Some(action) if app.try_state::<App>().is_some() => shortcuts::act(app, action),
                _ => show(app),
            },
        ))
        // Quick secret shortcuts on X11 and macOS (#26); `shortcuts.rs` registers them.
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        // Start at Login (#21): an XDG autostart entry or a launch agent, off until the person turns it on.
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![HIDDEN]),
        ))
        // Open Store, Export Store and Import Key pick files from Rust (`packages/native`).
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(handler())
        .setup(|app| {
            let state = App::paths()
                .ok_or_else(|| {
                    crate::app::Failure::message("HOME or the runtime directory is unavailable.")
                })
                .and_then(|paths| {
                    App::new(
                        paths,
                        Cost::calibrated(),
                        Box::new(SystemBoard::default()),
                        Box::new(Hid::default()),
                    )
                });
            match state {
                Ok(state) => {
                    app.manage(state);
                }
                Err(error) => {
                    tracing::warn!(error = %error, "native.app.start-failed");
                    app.manage(crate::app::StartupProblem(error));
                    show(app.handle());
                    return Ok(());
                }
            }
            app.state::<App>().keys(shortcuts::bind(app.handle()));
            let handle = app.handle().clone();
            let reading = handle.clone();
            watch_quit(handle.clone())?;
            let lock_monitor = std::sync::Arc::new(LockMonitor::default());
            #[cfg(target_os = "linux")]
            app.manage(std::sync::Arc::clone(&lock_monitor));
            watch_locks(
                move || reading.state::<App>().idle_lock(),
                move |trigger| {
                    tracing::info!(trigger = ?trigger, "native.store.lock-triggered");
                    handle.state::<App>().lock();
                },
                lock_monitor,
            );
            match tray::start(app.handle()) {
                Ok(()) => {
                    app.manage(Tray);
                }
                // Without a tray (no StatusNotifier host), closing the window quits.
                Err(error) => tracing::warn!(error = %error, "native.tray.failed"),
            }
            let command = std::env::args().nth(1);
            match command.as_deref().and_then(Action::parse) {
                Some(action) => shortcuts::act(app.handle(), action),
                None if command.as_deref() != Some(HIDDEN) => show(app.handle()),
                None => {}
            }
            Ok(())
        })
        // With a tray, closing the window hides it; Quit is in the tray menu. The picker hides
        // when it is closed or loses the focus.
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } if window.label() == PICKER => {
                api.prevent_close();
                dismiss(window.app_handle());
            }
            WindowEvent::CloseRequested { api, .. } if window.try_state::<Tray>().is_some() => {
                api.prevent_close();
                hide(window);
            }
            WindowEvent::Focused(false) if window.label() == PICKER => {
                dismiss(window.app_handle());
            }
            _ => {}
        })
        .build(context);
    #[cfg_attr(not(target_os = "macos"), expect(unused_mut))]
    let mut app = match app {
        Ok(app) => app,
        Err(error) => {
            tracing::error!(error = %error, "native.app.failed");
            std::process::exit(1);
        }
    };
    // A menu bar app: no Dock icon and no place in the app switcher. Set before the event loop starts:
    // in `setup` the Dock has already shown the icon and keeps it among the recent apps.
    #[cfg(target_os = "macos")]
    app.set_activation_policy(tauri::ActivationPolicy::Accessory);
    app.run(|app, event| match event {
        // Quitting closes every connection and removes every socket (#17).
        RunEvent::Exit => {
            if let Some(state) = app.try_state::<App>() {
                state.close();
            }
        }
        // Opened again from the Finder while it runs, which starts no second launch on macOS.
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show(app),
        _ => {}
    });
}

/// Subscribes synchronously so the app is ready to handle termination before it shows a window.
pub fn termination_signal() -> std::io::Result<impl Future<Output = bool> + Send> {
    let mut signals = Signals::new([Signal::Term, Signal::Int, Signal::Hup])?;
    Ok(async move { matches!(signals.next().await, Some(Ok(_))) })
}

/// Route termination through the normal Exit event so the connection engine can clean up.
fn watch_quit(handle: tauri::AppHandle) -> std::io::Result<()> {
    let termination = termination_signal()?;
    tauri::async_runtime::spawn(async move {
        if termination.await {
            handle.exit(0);
        }
    });
    Ok(())
}

fn hide(window: &Window) {
    if let Err(error) = window.hide() {
        tracing::warn!(error = %error, "native.window.hide-failed");
    }
}
