//! The tray icon (#19), in the menu bar on macOS: a dot on the app icon says at a glance whether an enabled host is
//! connected (green) or failed (red), and the menu lists the hosts to turn on and off. While the
//! store is locked the menu lists no hosts, since their names are encrypted.

use std::time::Duration;

use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Manager, Wry};

use crate::app::{App, Glance, TrayView};

/// How often the tray reads the hosts' states.
const REFRESH: Duration = Duration::from_secs(1);
const SHOW: &str = "show";
const LOCK: &str = "lock";
const QUIT: &str = "quit";
/// Prefix of a host's menu item id; the host id follows.
const HOST: &str = "host:";
const CONNECTED: [u8; 3] = [0x16, 0xa3, 0x4a];
const FAILED: [u8; 3] = [0xdc, 0x26, 0x26];

/// Present when the tray icon was made, so closing the window hides it instead of quitting.
pub struct Tray;

/// Makes the tray icon and keeps it current on a thread of its own.
pub fn start(app: &AppHandle) -> tauri::Result<()> {
    let view = app.state::<App>().tray();
    let tray = TrayIconBuilder::with_id("sshable")
        .icon(icon(view.glance))
        .tooltip(tooltip(&view))
        .menu(&menu(app, &view)?)
        .on_menu_event(clicked)
        .build(app)?;
    let handle = app.clone();
    std::thread::Builder::new()
        .name("sshable-tray".to_owned())
        .spawn(move || refresh(&handle, &tray, view))?;
    Ok(())
}

/// Rebuilds the menu and the icon when the hosts or their states change.
fn refresh(app: &AppHandle, tray: &TrayIcon, mut shown: TrayView) {
    loop {
        std::thread::sleep(REFRESH);
        let view = app.state::<App>().tray();
        if view == shown {
            continue;
        }
        // A reconnect in the background may need a touch or a PIN, and only the window says so.
        if view.asks && !shown.asks {
            crate::show(app);
        }
        let updated = menu(app, &view)
            .and_then(|menu| tray.set_menu(Some(menu)))
            .and_then(|()| tray.set_icon(Some(icon(view.glance))))
            .and_then(|()| tray.set_tooltip(Some(tooltip(&view))));
        if let Err(error) = updated {
            tracing::warn!(error = %error, "native.tray.update-failed");
        }
        shown = view;
    }
}

fn menu(app: &AppHandle, view: &TrayView) -> tauri::Result<Menu<Wry>> {
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(
        app,
        SHOW,
        "Show SSHable",
        true,
        None::<&str>,
    )?)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    for host in &view.hosts {
        let label = format!("{} ({})", host.name, host.status);
        let id = format!("{HOST}{}", host.id);
        menu.append(&CheckMenuItem::with_id(
            app,
            id,
            label,
            true,
            host.enabled,
            None::<&str>,
        )?)?;
    }
    if !view.hosts.is_empty() {
        menu.append(&PredefinedMenuItem::separator(app)?)?;
    }
    let lock = if view.locked { "Unlock" } else { "Lock" };
    menu.append(&MenuItem::with_id(app, LOCK, lock, true, None::<&str>)?)?;
    menu.append(&MenuItem::with_id(app, QUIT, "Quit", true, None::<&str>)?)?;
    Ok(menu)
}

fn clicked(app: &AppHandle, event: MenuEvent) {
    let id = event.id().as_ref();
    match id {
        SHOW => crate::show(app),
        QUIT => app.exit(0),
        LOCK => {
            if app.state::<App>().tray().locked {
                crate::show(app);
            } else {
                app.state::<App>().lock();
            }
        }
        _ => {
            if let Some(host) = id.strip_prefix(HOST) {
                toggle(app.clone(), host.to_owned());
            }
        }
    }
}

/// Turns a host on or off; a failure shows on its row, as from the window.
fn toggle(app: AppHandle, host: String) {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<App>();
        let enabled = state
            .tray()
            .hosts
            .iter()
            .any(|item| item.id == host && item.enabled);
        let result = if enabled {
            state.disable(&host)
        } else {
            state.enable(&host)
        };
        if result.is_err() {
            tracing::info!(host_id = %host, "native.tray.toggle-failed");
        }
    });
}

fn tooltip(view: &TrayView) -> &'static str {
    match (view.locked, view.glance) {
        (_, Glance::Failed) => "SSHable: a host failed",
        (true, _) => "SSHable: locked",
        (false, Glance::Connected) => "SSHable: connected",
        (false, Glance::Idle) => "SSHable",
    }
}

/// The app icon with a status dot in the lower right corner.
fn icon(glance: Glance) -> Image<'static> {
    let base = tauri::include_image!("icons/tray.png");
    let (width, height) = (base.width(), base.height());
    let mut pixels = base.rgba().to_vec();
    let color = match glance {
        Glance::Idle => return Image::new_owned(pixels, width, height),
        Glance::Connected => CONNECTED,
        Glance::Failed => FAILED,
    };
    let radius = f64::from(width) * 0.22;
    let center = (
        f64::from(width) - radius - 1.0,
        f64::from(height) - radius - 1.0,
    );
    for y in 0..height {
        for x in 0..width {
            let dx = f64::from(x) + 0.5 - center.0;
            let dy = f64::from(y) + 0.5 - center.1;
            let distance = dx.hypot(dy);
            if distance > radius {
                continue;
            }
            let index = ((y * width + x) * 4) as usize;
            // A white ring keeps the dot visible on dark and light panels.
            let fill = if distance > radius - 2.5 {
                [0xff, 0xff, 0xff]
            } else {
                color
            };
            pixels[index..index + 3].copy_from_slice(&fill);
            pixels[index + 3] = 0xff;
        }
    }
    Image::new_owned(pixels, width, height)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(image: &Image<'_>, x: u32, y: u32) -> [u8; 4] {
        let index = ((y * image.width() + x) * 4) as usize;
        image.rgba()[index..index + 4]
            .try_into()
            .expect("four channels")
    }

    #[test]
    fn the_dot_shows_the_glance() {
        let corner = |glance| {
            let image = icon(glance);
            let (x, y) = (image.width() - 9, image.height() - 9);
            pixel(&image, x, y)
        };
        assert_eq!(corner(Glance::Connected), [0x16, 0xa3, 0x4a, 0xff]);
        assert_eq!(corner(Glance::Failed), [0xdc, 0x26, 0x26, 0xff]);
        assert_ne!(corner(Glance::Idle), corner(Glance::Connected));
    }
}
