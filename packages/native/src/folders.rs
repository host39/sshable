//! Where SSHable keeps its files.
//!
//! | Folder | Linux | macOS |
//! | --- | --- | --- |
//! | Settings | `$XDG_CONFIG_HOME/sshable` | `~/Library/Application Support/SSHable` |
//! | Store | `$XDG_DATA_HOME/sshable` | the same |
//! | State | `$XDG_STATE_HOME/sshable` | the same |
//! | Sockets | `$XDG_RUNTIME_DIR/sshable` | `~/.ssh/sshable` |
//!
//! macOS has no runtime folder: its temporary folder is cleaned while apps run, its path leaves too
//! little of the 104 bytes a socket path may have, and `Application Support` has a space, which
//! `ssh -o` values cannot carry.

use std::path::PathBuf;

pub(crate) fn config() -> Option<PathBuf> {
    folder("XDG_CONFIG_HOME", ".config")
}

pub(crate) fn data() -> Option<PathBuf> {
    folder("XDG_DATA_HOME", ".local/share")
}

pub(crate) fn state() -> Option<PathBuf> {
    folder("XDG_STATE_HOME", ".local/state")
}

#[cfg(target_os = "linux")]
pub(crate) fn runtime() -> Option<PathBuf> {
    absolute("XDG_RUNTIME_DIR").map(|path| path.join("sshable"))
}

#[cfg(target_os = "macos")]
pub(crate) fn runtime() -> Option<PathBuf> {
    absolute("HOME").map(|home| home.join(".ssh/sshable"))
}

/// The XDG folder in `variable`, or `fallback` under the home folder.
#[cfg(target_os = "linux")]
fn folder(variable: &str, fallback: &str) -> Option<PathBuf> {
    let base = absolute(variable)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(fallback)))?;
    Some(base.join("sshable"))
}

/// XDG variables do not count: apps started from the Finder never see the shell's, so the same
/// app would open another store in a terminal.
#[cfg(target_os = "macos")]
fn folder(_variable: &str, _fallback: &str) -> Option<PathBuf> {
    absolute("HOME").map(|home| home.join("Library/Application Support/SSHable"))
}

fn absolute(variable: &str) -> Option<PathBuf> {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}
