//! Shared Rust for the SSHable desktop app (`packages/native/README.md`): the setup the shell runs
//! (logging, the main window, process hardening), per-machine settings, control sockets and the
//! encrypted store. Platform code stays in
//! `apps/dap`; this package never depends on an app.

mod control;
mod harden;
mod settings;
mod store;

pub use crate::control::{ControlError, ControlPath, Target, too_long};
pub use crate::harden::harden;
pub use crate::settings::{Settings, WhileLocked};
pub use crate::store::{Body, Cost, Host, Seen, Store, StoreError};

use tauri::{AppHandle, Manager, Runtime};
use tracing_subscriber::EnvFilter;

/// The label of the app's only window (`tauri.conf.json`).
pub const MAIN: &str = "main";

/// Logs to stderr, filtered by `RUST_LOG` (default `info`).
pub fn logging() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
}

/// Shows, unminimizes and focuses the main window.
pub fn show<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN) {
        let shown = window
            .show()
            .and_then(|()| window.unminimize())
            .and_then(|()| window.set_focus());
        if let Err(error) = shown {
            tracing::warn!(error = %error, "native.window.show.failed");
        }
    }
}
