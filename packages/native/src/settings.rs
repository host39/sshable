//! Per-machine settings (ADR-002): a plain JSON file under `$XDG_CONFIG_HOME/sshable/`, outside
//! the encrypted store, so they need no unlocking and do not travel with it. They hold no host data.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::control::ControlPath;
use crate::store::Store;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// The `ControlPath` pattern of every enabled host (#12).
    pub control_path: ControlPath,
    /// What enabled connections do while the store is locked (#14).
    pub while_locked: WhileLocked,
    /// The ids of the hosts turned on in the window (#19), turned on again after each unlock.
    /// Per machine: a copied store starts with every host off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enabled: Vec<String>,
    /// Minutes of session idle before the store locks (#32); 0 never locks on idle.
    pub idle_lock_minutes: u32,
    /// The store file Open Store picked (#20), absolute; unset means [`Store::path`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<PathBuf>,
    /// The global shortcuts of quick secrets (#26).
    pub shortcuts: Shortcuts,
    /// Seconds before a copied quick secret leaves the clipboard (#26).
    pub clipboard_seconds: u32,
}

/// The global shortcuts of quick secrets (#26), as `Ctrl+Alt+K`. Ctrl+Alt+L is left alone: KDE,
/// Xfce and Cinnamon lock the screen with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Shortcuts {
    /// Opens the picker of the connected hosts' quick secrets.
    pub pick: String,
    /// Copies the last picked secret again.
    pub repeat: String,
}

impl Default for Shortcuts {
    fn default() -> Self {
        Self {
            pick: "Ctrl+Alt+K".to_owned(),
            repeat: "Ctrl+Alt+J".to_owned(),
        }
    }
}

/// What enabled connections do while the store is locked (#14). The owner chose to keep them:
/// the person may be using them.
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

impl Default for Settings {
    fn default() -> Self {
        Self {
            control_path: ControlPath::default(),
            while_locked: WhileLocked::default(),
            enabled: Vec::new(),
            idle_lock_minutes: 15,
            store: None,
            shortcuts: Shortcuts::default(),
            clipboard_seconds: Self::CLIPBOARD_SECONDS,
        }
    }
}

impl Settings {
    /// How long a copied quick secret stays on the clipboard by default.
    pub const CLIPBOARD_SECONDS: u32 = 30;
    /// The shortest and longest clipboard times the window accepts.
    pub const CLIPBOARD_RANGE: std::ops::RangeInclusive<u32> = 5..=600;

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
        let settings: Self = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        if settings.store.as_deref().is_some_and(Path::is_relative) {
            return Err(io::Error::other(
                "The store path in settings.json must be absolute.",
            ));
        }
        Ok(settings)
    }

    /// The idle time after which the store locks, `None` for never.
    pub fn idle_lock(&self) -> Option<Duration> {
        (self.idle_lock_minutes > 0)
            .then(|| Duration::from_secs(u64::from(self.idle_lock_minutes) * 60))
    }

    /// How long a copied quick secret stays on the clipboard.
    pub fn clipboard(&self) -> Duration {
        Duration::from_secs(u64::from(self.clipboard_seconds))
    }

    /// The store file to open: the one Open Store picked, or the default.
    pub fn store_path(&self) -> Option<PathBuf> {
        self.store.clone().or_else(Store::path)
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
        assert_eq!(settings.idle_lock(), Some(Duration::from_secs(15 * 60)));
        assert_eq!(settings.clipboard(), Duration::from_secs(30));
        assert_eq!(settings.shortcuts.pick, "Ctrl+Alt+K");
        assert_eq!(settings.shortcuts.repeat, "Ctrl+Alt+J");
    }

    #[test]
    fn saves_and_loads_the_control_path() {
        let root = scratch("round-trip");
        let path = root.join("sshable/settings.json");
        let settings = Settings {
            control_path: ControlPath::new("/run/user/1000/ssh/%C").expect("valid"),
            while_locked: WhileLocked::CloseAll,
            enabled: vec!["host-one".to_owned()],
            idle_lock_minutes: 0,
            store: Some(PathBuf::from("/media/usb/store.sshable")),
            shortcuts: Shortcuts {
                pick: "Super+P".to_owned(),
                repeat: "Super+R".to_owned(),
            },
            clipboard_seconds: 45,
        };
        settings.save(&path).expect("saved");
        assert_eq!(
            fs::read_to_string(&path).expect("written"),
            "{\n  \"controlPath\": \"/run/user/1000/ssh/%C\",\n  \"whileLocked\": \"closeAll\",\n  \"enabled\": [\n    \"host-one\"\n  ],\n  \"idleLockMinutes\": 0,\n  \"store\": \"/media/usb/store.sshable\",\n  \"shortcuts\": {\n    \"pick\": \"Super+P\",\n    \"repeat\": \"Super+R\"\n  },\n  \"clipboardSeconds\": 45\n}"
        );
        assert_eq!(settings.idle_lock(), None);
        assert_eq!(
            settings.store_path(),
            Some(PathBuf::from("/media/usb/store.sshable"))
        );
        assert_eq!(Settings::load(&path).expect("loaded"), settings);
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn refuses_a_relative_store_path() {
        let root = scratch("relative-store");
        let path = root.join("settings.json");
        fs::create_dir_all(&root).expect("created");
        fs::write(&path, r#"{"store":"store.sshable"}"#).expect("written");
        assert!(Settings::load(&path).is_err());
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
