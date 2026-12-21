//! Shared Rust for the SSHable desktop app (`packages/native/README.md`): the setup the shell runs
//! (logging, the main window, process hardening), per-machine settings, control sockets, the
//! encrypted store with its hosts and keys, host key scans, the connections of enabled hosts and
//! the window's commands. Platform code stays in `apps/dap`; this package never depends on an app.

mod app;
mod clipboard;
mod connect;
mod control;
mod fido;
mod harden;
mod scan;
mod settings;
mod store;
mod triggers;

pub use crate::app::{
    App, AskView, Bind, Failure, FoundKey, Glance, HostForm, HostView, KeyForm, KeyView, PICKER,
    Paths, PickerHost, PickerView, Repeat, Row, ScanView, SecretChange, SecretForm, SecretView,
    SecurityKeyView, SettingsForm, Status, StoreState, TrayHost, TrayView, handler, pick, repeat,
};
pub use crate::clipboard::{Board, Clipboard, SystemBoard};
pub use crate::connect::{Ask, ConnectError, Connections, Login, State, helper};
pub use crate::control::{ControlError, ControlPath, Target, too_long};
pub use crate::fido::{FidoError, Finder, Hid, REPORT, Reports, SecurityKeys};
#[cfg(any(test, feature = "testing"))]
pub use crate::fido::{SoftwareKey, SoftwareKeys};
pub use crate::harden::harden;
pub use crate::scan::{HostKey, scan};
pub use crate::settings::{Settings, Shortcuts, WhileLocked};
pub use crate::store::{
    Body, Change, Cost, Host, HostInput, HostSummary, Key, KeyInput, KeyKind, KeySummary, KeyType,
    QuickSecret, SecretInput, SecurityKey, Seen, Store, StoreError, Totp, TotpAlgorithm,
    fingerprint,
};
pub use crate::triggers::{Trigger, watch_locks};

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
