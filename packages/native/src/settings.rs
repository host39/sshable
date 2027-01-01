//! Per-machine settings (ADR-002): a plain JSON file in the settings
//! folder (`folders`), outside the encrypted store, so they need no unlocking and do not travel with it. They hold no host data.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::control::ControlPath;
use crate::folders;
use crate::store::{Store, write_atomic};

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

    /// `settings.json` in the settings folder (`folders`).
    pub fn path() -> Option<PathBuf> {
        Some(folders::config()?.join("settings.json"))
    }

    /// Loads machine settings, keeping the original bytes before recovering damaged input.
    pub fn load(path: &Path) -> io::Result<(Self, Option<String>)> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok((Self::default(), None));
            }
            Err(error) => return Err(error),
        };
        if let Ok(settings) = serde_json::from_slice::<Self>(&bytes)
            && settings.store.as_deref().is_none_or(Path::is_absolute)
            && settings.idle_lock_minutes <= 1440
            && Self::CLIPBOARD_RANGE.contains(&settings.clipboard_seconds)
            && !settings.shortcuts.pick.trim().is_empty()
            && !settings.shortcuts.repeat.trim().is_empty()
            && !settings
                .shortcuts
                .pick
                .eq_ignore_ascii_case(&settings.shortcuts.repeat)
        {
            return Ok((settings, None));
        }

        let backup = backup_settings(path, &bytes)?;
        let (settings, reason) = Self::recover(&bytes);
        let notice = format!(
            "At startup, some settings could not be read. {reason} The original is saved at {}. If your store is missing, look for the existing file before creating a new one.",
            backup.display()
        );
        Ok((settings, Some(notice)))
    }

    fn recover(bytes: &[u8]) -> (Self, String) {
        let mut settings = Self {
            while_locked: WhileLocked::CloseAll,
            ..Self::default()
        };
        let Ok(Value::Object(mut fields)) = serde_json::from_slice::<Value>(bytes) else {
            return (
                settings,
                "The settings file is not a valid JSON object. Safe defaults are in use."
                    .to_owned(),
            );
        };
        let mut invalid = Vec::new();
        recover_field(
            &mut fields,
            "controlPath",
            &mut settings.control_path,
            |_| true,
            &mut invalid,
        );
        recover_field(
            &mut fields,
            "whileLocked",
            &mut settings.while_locked,
            |_| true,
            &mut invalid,
        );
        recover_field(
            &mut fields,
            "idleLockMinutes",
            &mut settings.idle_lock_minutes,
            |n| *n <= 1440,
            &mut invalid,
        );
        recover_field(
            &mut fields,
            "clipboardSeconds",
            &mut settings.clipboard_seconds,
            |n| Self::CLIPBOARD_RANGE.contains(n),
            &mut invalid,
        );
        recover_field(
            &mut fields,
            "enabled",
            &mut settings.enabled,
            |_| true,
            &mut invalid,
        );
        recover_field(
            &mut fields,
            "store",
            &mut settings.store,
            |p| p.as_deref().is_none_or(Path::is_absolute),
            &mut invalid,
        );
        let mut unknown = false;
        if let Some(shortcuts) = fields.remove("shortcuts") {
            if let Value::Object(mut shortcuts) = shortcuts {
                recover_field(
                    &mut shortcuts,
                    "pick",
                    &mut settings.shortcuts.pick,
                    |s| !s.trim().is_empty(),
                    &mut invalid,
                );
                recover_field(
                    &mut shortcuts,
                    "repeat",
                    &mut settings.shortcuts.repeat,
                    |s| !s.trim().is_empty(),
                    &mut invalid,
                );
                unknown = !shortcuts.is_empty();
            } else {
                invalid.push("shortcuts");
            }
        }
        if settings
            .shortcuts
            .pick
            .eq_ignore_ascii_case(&settings.shortcuts.repeat)
        {
            settings.shortcuts = Shortcuts::default();
            invalid.push("shortcuts");
        }
        let mut notes = Vec::new();
        if !invalid.is_empty() {
            notes.push(format!("Using defaults for {}.", invalid.join(", ")));
        }
        if unknown || !fields.is_empty() {
            notes.push("Unknown fields were ignored.".to_owned());
        }
        (settings, notes.join(" "))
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

    /// Saves the settings and syncs the file and directory before returning.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        write_atomic(path, &json)
    }
}

fn recover_field<T: DeserializeOwned>(
    fields: &mut Map<String, Value>,
    name: &'static str,
    target: &mut T,
    valid: impl FnOnce(&T) -> bool,
    invalid: &mut Vec<&'static str>,
) {
    if let Some(value) = fields.remove(name) {
        match serde_json::from_value(value) {
            Ok(value) if valid(&value) => *target = value,
            _ => invalid.push(name),
        }
    }
}

fn backup_settings(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let backup = path.with_extension("json.unreadable");
    let backup = match fs::read(&backup) {
        Ok(existing) if existing == bytes => return Ok(backup),
        Ok(_) => {
            let epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?;
            path.with_extension(format!(
                "json.unreadable-{}-{}",
                epoch.as_nanos(),
                std::process::id()
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => backup,
        Err(error) => return Err(error),
    };
    write_atomic(&backup, bytes)?;
    Ok(backup)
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
    fn salvages_valid_settings_and_reports_bad_fields() {
        let bytes = br#"{"whileLocked":"typo","idleLockMinutes":25,"store":"/backup/store.sshable","shortcuts":{"pick":"Super+K","repeat":17},"other":true}"#;
        let (settings, notice) = Settings::recover(bytes);
        assert_eq!(settings.while_locked, WhileLocked::CloseAll);
        assert_eq!(settings.idle_lock_minutes, 25);
        assert_eq!(settings.store, Some(PathBuf::from("/backup/store.sshable")));
        assert_eq!(settings.shortcuts.pick, "Super+K");
        assert_eq!(settings.shortcuts.repeat, Shortcuts::default().repeat);
        assert!(notice.contains("whileLocked"));
        assert!(notice.contains("Unknown fields"));
    }

    #[test]
    fn empty_settings_use_safe_defaults_and_keep_backup() {
        let root = scratch("empty");
        let path = root.join("settings.json");
        fs::create_dir_all(&root).expect("created");
        fs::write(&path, []).expect("written");
        let (settings, notice) = Settings::load(&path).expect("recovered");
        assert_eq!(settings.while_locked, WhileLocked::CloseAll);
        assert_eq!(settings.idle_lock_minutes, 15);
        assert!(notice.is_some_and(|message| message.contains("valid JSON object")));
        settings.save(&path).expect("replaced");
        assert!(Settings::load(&path).expect("loaded").1.is_none());
        assert_eq!(
            fs::read(path.with_extension("json.unreadable")).expect("backup"),
            b""
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn missing_file_gives_defaults() {
        let root = scratch("missing");
        let settings = Settings::load(&root.join("settings.json"))
            .expect("defaults")
            .0;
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
        assert_eq!(Settings::load(&path).expect("loaded"), (settings, None));
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn refuses_a_relative_store_path() {
        let root = scratch("relative-store");
        let path = root.join("settings.json");
        fs::create_dir_all(&root).expect("created");
        fs::write(&path, r#"{"store":"store.sshable"}"#).expect("written");
        let (settings, notice) = Settings::load(&path).expect("recovered");
        assert_eq!(settings.while_locked, WhileLocked::CloseAll);
        assert!(notice.is_some());
        assert_eq!(
            fs::read(path.with_extension("json.unreadable")).expect("backup"),
            fs::read(&path).expect("original"),
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn refuses_an_invalid_control_path() {
        let root = scratch("invalid");
        let path = root.join("settings.json");
        fs::create_dir_all(&root).expect("created");
        fs::write(&path, r#"{"controlPath":"sockets/%C"}"#).expect("written");
        let (settings, notice) = Settings::load(&path).expect("recovered");
        assert_eq!(settings.while_locked, WhileLocked::CloseAll);
        assert!(notice.is_some());
        assert_eq!(
            fs::read(path.with_extension("json.unreadable")).expect("backup"),
            fs::read(&path).expect("original"),
        );
        fs::remove_dir_all(root).expect("cleanup");
    }
}
