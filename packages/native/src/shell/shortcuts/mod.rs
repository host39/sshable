//! The global shortcuts of quick secrets (#26, ADR-001). On X11 and macOS the global shortcut
//! plugin grabs the keys. On Wayland apps cannot grab keys: SSHable asks the desktop through the XDG Desktop
//! Portal `GlobalShortcuts` interface (KDE Plasma, GNOME 48 and later), which lets the person
//! confirm or change the keys. Where neither works, the person binds `sshable pick` and
//! `sshable repeat` in the desktop's own keyboard settings; a second launch hands its command to
//! the running app.

#[cfg(target_os = "linux")]
mod portal;

use tauri::{AppHandle, Runtime};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::app::Bind;
use crate::settings::Shortcuts;

/// What a shortcut or a `sshable <command>` launch asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Pick,
    Repeat,
}

impl Action {
    /// The action a command line names: `sshable pick` or `sshable repeat`.
    pub fn parse(argument: &str) -> Option<Self> {
        match argument {
            "pick" => Some(Self::Pick),
            "repeat" => Some(Self::Repeat),
            _ => None,
        }
    }

    #[cfg(target_os = "linux")]
    fn id(self) -> &'static str {
        match self {
            Self::Pick => "pick",
            Self::Repeat => "repeat",
        }
    }
}

/// Runs `action` off the event loop: it waits for the store's lock, which an unlock holds for
/// about a second.
pub fn act<R: Runtime>(app: &AppHandle<R>, action: Action) {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || match action {
        Action::Pick => crate::pick(&app),
        Action::Repeat => crate::repeat(&app),
    });
}

/// The shortcut setup the app calls at start and after the shortcuts change in settings.
pub fn bind<R: Runtime>(app: &AppHandle<R>) -> Bind {
    let app = app.clone();
    #[cfg(target_os = "linux")]
    let portal = portal::Portal::find();
    Box::new(move |shortcuts: &Shortcuts| {
        let (pick, repeat) = (parse(&shortcuts.pick)?, parse(&shortcuts.repeat)?);
        #[cfg(target_os = "linux")]
        if let Some(portal) = &portal {
            return portal.bind(&app, shortcuts);
        }
        grab(&app, pick, repeat)
    })
}

/// A shortcut in the global shortcut plugin's words, which SSHable's settings use too.
fn parse(text: &str) -> Result<Shortcut, String> {
    text.parse().map_err(|_| {
        format!("{text} is not a shortcut SSHable understands. Write it like Ctrl+Alt+K.")
    })
}

/// X11 and macOS: grabs both keys for the whole desktop.
fn grab<R: Runtime>(app: &AppHandle<R>, pick: Shortcut, repeat: Shortcut) -> Result<(), String> {
    let keys = app.global_shortcut();
    if let Err(error) = keys.unregister_all() {
        tracing::warn!(error = %error, "native.shortcuts.unregister-failed");
    }
    for (shortcut, action) in [(pick, Action::Pick), (repeat, Action::Repeat)] {
        keys.on_shortcut(shortcut, move |app, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                act(app, action);
            }
        })
        .map_err(|error| {
            tracing::info!(error = %error, "native.shortcuts.register-failed");
            format!("{shortcut} could not be set up: another app may use it. Pick other keys.")
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_default_shortcuts_and_refuses_nonsense() {
        let defaults = Shortcuts::default();
        assert!(parse(&defaults.pick).is_ok());
        assert!(parse(&defaults.repeat).is_ok());
        assert!(parse("Ctrl+Banana").is_err());
    }

    #[test]
    fn reads_commands() {
        assert_eq!(Action::parse("pick"), Some(Action::Pick));
        assert_eq!(Action::parse("repeat"), Some(Action::Repeat));
        assert_eq!(Action::parse("--hidden"), None);
    }
}
