//! Per-machine settings (ADR-002): a plain JSON file under `$XDG_CONFIG_HOME/sshable/`, outside
//! the encrypted store, so they need no unlocking and do not travel with it. They hold no host data.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::control::ControlPath;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// The `ControlPath` pattern of every enabled host (#12).
    pub control_path: ControlPath,
    /// What enabled connections do while the store is locked (#14).
    pub while_locked: WhileLocked,
}

/// What enabled connections do while the store is locked (#14). The default is the owner's
/// open question in #14; changing it is a one-word edit here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WhileLocked {
    /// Live control sockets stay up, nothing new connects, and a dropped connection waits for the
    /// unlock (shown as Locked) instead of reconnecting, since reconnecting needs the secrets.
    #[default]
    KeepOpen,
    /// Locking closes every control socket.
    CloseAll,
}

impl Settings {
    /// `$XDG_CONFIG_HOME/sshable/settings.json`, or `~/.config/sshable/settings.json`.
    pub fn path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
        Some(base.join("sshable/settings.json"))
    }

    /// Reads the settings, or the defaults when the file does not exist yet.
    pub fn load(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    /// Writes the settings through a temporary file and a rename, so a crash never leaves half a
    /// file.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(directory) = path.parent() {
            fs::create_dir_all(directory)?;
        }
        let temporary = path.with_extension("json.tmp");
        let json = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        fs::write(&temporary, json)?;
        fs::rename(temporary, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("sshable-settings-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn missing_file_gives_defaults() {
        let root = scratch("missing");
        let settings = Settings::load(&root.join("settings.json")).expect("defaults");
        assert_eq!(settings.control_path.pattern(), ControlPath::DEFAULT);
        assert_eq!(settings.while_locked, WhileLocked::KeepOpen);
    }

    #[test]
    fn saves_and_loads_the_control_path() {
        let root = scratch("round-trip");
        let path = root.join("sshable/settings.json");
        let settings = Settings {
            control_path: ControlPath::new("/run/user/1000/ssh/%C").expect("valid"),
            while_locked: WhileLocked::CloseAll,
        };
        settings.save(&path).expect("saved");
        assert_eq!(
            fs::read_to_string(&path).expect("written"),
            "{\n  \"controlPath\": \"/run/user/1000/ssh/%C\",\n  \"whileLocked\": \"closeAll\"\n}"
        );
        assert_eq!(Settings::load(&path).expect("loaded"), settings);
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn refuses_an_invalid_control_path() {
        let root = scratch("invalid");
        let path = root.join("settings.json");
        fs::create_dir_all(&root).expect("created");
        fs::write(&path, r#"{"controlPath":"sockets/%C"}"#).expect("written");
        assert!(Settings::load(&path).is_err());
        fs::remove_dir_all(root).expect("cleanup");
    }
}
