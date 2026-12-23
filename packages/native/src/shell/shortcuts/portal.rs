//! Quick secret shortcuts on Wayland, through the XDG Desktop Portal `GlobalShortcuts` interface.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{AppHandle, Runtime};
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

use crate::settings::Shortcuts;
use crate::shell::shortcuts::{Action, act};

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const GLOBAL_SHORTCUTS: &str = "org.freedesktop.portal.GlobalShortcuts";
const REQUEST: &str = "org.freedesktop.portal.Request";
/// The token of SSHable's portal session; its object path follows from it.
const SESSION_TOKEN: &str = "sshable";

/// The portal of a Wayland session, bound once.
pub struct Portal(AtomicBool);

impl Portal {
    /// `None` on X11, where SSHable grabs the keys itself.
    pub fn find() -> Option<Self> {
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var("XDG_SESSION_TYPE").is_ok_and(|kind| kind == "wayland");
        wayland.then(|| Self(AtomicBool::new(false)))
    }

    pub fn bind<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        shortcuts: &Shortcuts,
    ) -> Result<(), String> {
        if self.0.load(Ordering::Acquire) {
            return Err(
                "This desktop keeps the shortcuts itself: change them in its keyboard \
                        settings, where SSHable's are listed."
                    .to_owned(),
            );
        }
        start(app.clone(), shortcuts).map_err(|error| {
            tracing::info!(error = %error, "native.shortcuts.portal-missing");
            commands()
        })?;
        self.0.store(true, Ordering::Release);
        Ok(())
    }
}

/// What to do where no shortcut can be set up: bind the commands in the desktop.
fn commands() -> String {
    // An AppImage runs from a temporary mount; the file the person starts is in `APPIMAGE`.
    let program = std::env::var("APPIMAGE")
        .ok()
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .map(|path| path.display().to_string())
        })
        .unwrap_or_else(|| "sshable".to_owned());
    format!(
        "This desktop does not let apps set global shortcuts. In its keyboard settings, add \
         custom shortcuts that run `{program} pick` and `{program} repeat`."
    )
}

/// Checks that the desktop offers the portal, then binds and listens on a thread of its
/// own, since the desktop may ask the person to confirm the keys first.
fn start<R: Runtime>(app: AppHandle<R>, shortcuts: &Shortcuts) -> zbus::Result<()> {
    let bus = Connection::session()?;
    let proxy = Proxy::new(&bus, PORTAL, PORTAL_PATH, GLOBAL_SHORTCUTS)?;
    proxy.get_property::<u32>("version")?;
    let triggers = [
        (Action::Pick, trigger(&shortcuts.pick)),
        (Action::Repeat, trigger(&shortcuts.repeat)),
    ];
    std::thread::Builder::new()
        .name("sshable-shortcuts".to_owned())
        .spawn(move || {
            if let Err(error) = listen(&app, &bus, &triggers) {
                tracing::warn!(error = %error, "native.shortcuts.portal-failed");
            }
        })
        .map_err(|error| zbus::Error::Failure(error.to_string()))?;
    Ok(())
}

fn listen<R: Runtime>(
    app: &AppHandle<R>,
    bus: &Connection,
    triggers: &[(Action, String)],
) -> zbus::Result<()> {
    let proxy = Proxy::new(bus, PORTAL, PORTAL_PATH, GLOBAL_SHORTCUTS)?;
    let sender = bus
        .unique_name()
        .map(|name| name.trim_start_matches(':').replace('.', "_"))
        .ok_or_else(|| zbus::Error::Failure("no unique bus name".to_owned()))?;
    let session =
        OwnedObjectPath::try_from(format!("{PORTAL_PATH}/session/{sender}/{SESSION_TOKEN}"))?;
    let options = HashMap::from([
        ("handle_token", Value::from("sshable_session")),
        ("session_handle_token", Value::from(SESSION_TOKEN)),
    ]);
    request(
        bus,
        &proxy,
        &sender,
        "sshable_session",
        "CreateSession",
        &(options,),
    )?;

    let shortcuts: Vec<(&str, HashMap<&str, Value<'_>>)> = triggers
        .iter()
        .map(|(action, trigger)| {
            let description = match action {
                Action::Pick => "Pick a quick secret",
                Action::Repeat => "Copy the last quick secret again",
            };
            (
                action.id(),
                HashMap::from([
                    ("description", Value::from(description)),
                    ("preferred_trigger", Value::from(trigger.as_str())),
                ]),
            )
        })
        .collect();
    let options = HashMap::from([("handle_token", Value::from("sshable_bind"))]);
    let mut activated = proxy.receive_signal("Activated")?;
    request(
        bus,
        &proxy,
        &sender,
        "sshable_bind",
        "BindShortcuts",
        &(ObjectPath::from(&session), shortcuts, "", options),
    )?;
    tracing::info!("native.shortcuts.portal-bound");
    for message in &mut activated {
        let (from, id, _timestamp, _options): (
            OwnedObjectPath,
            String,
            u64,
            HashMap<String, OwnedValue>,
        ) = message.body().deserialize()?;
        if from != session {
            continue;
        }
        if let Some(action) = Action::parse(&id) {
            act(app, action);
        }
    }
    Ok(())
}

/// Calls a portal method that answers through a request object, and waits for the answer.
fn request(
    bus: &Connection,
    proxy: &Proxy<'_>,
    sender: &str,
    token: &str,
    method: &str,
    body: &(impl serde::Serialize + zbus::zvariant::DynamicType),
) -> zbus::Result<()> {
    let path = format!("{PORTAL_PATH}/request/{sender}/{token}");
    let answer = Proxy::new(bus, PORTAL, path, REQUEST)?;
    let mut responses = answer.receive_signal("Response")?;
    proxy.call_method(method, body)?;
    let message = responses
        .next()
        .ok_or_else(|| zbus::Error::Failure(format!("{method} got no answer")))?;
    let (code, _results): (u32, HashMap<String, OwnedValue>) = message.body().deserialize()?;
    if code == 0 {
        Ok(())
    } else {
        Err(zbus::Error::Failure(format!(
            "{method} was refused ({code})"
        )))
    }
}

/// A shortcut as the XDG shortcuts specification writes it: `Ctrl+Alt+K` becomes `CTRL+ALT+k`.
fn trigger(text: &str) -> String {
    text.split('+')
        .map(|part| match part.trim().to_ascii_lowercase().as_str() {
            "ctrl" | "control" => "CTRL".to_owned(),
            "alt" | "option" => "ALT".to_owned(),
            "shift" => "SHIFT".to_owned(),
            "super" | "meta" | "cmd" | "command" | "logo" => "LOGO".to_owned(),
            key => key.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("+")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_portal_triggers() {
        assert_eq!(trigger("Ctrl+Alt+K"), "CTRL+ALT+k");
        assert_eq!(trigger("Super+Shift+F2"), "LOGO+SHIFT+f2");
    }
}
