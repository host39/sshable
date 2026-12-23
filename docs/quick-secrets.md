# Quick Secrets

Quick secrets are extra named secrets of a host, such as the root password for `su` or `sudo` after signing in as a normal user (#26). While the host is connected, a global shortcut puts one on the clipboard.

## Storing Them

The host form has a Quick Secrets panel: a name (unique per host, at most 64 characters) and the secret. Stored values are never shown again: Change types a new one, Remove drops it on Save. They live in the encrypted store with the rest of the host ([hosts](hosts.md), ADR-002), so the store file holds neither the names nor the values in the clear.

## Shortcuts

| Shortcut | Default | Does |
| --- | --- | --- |
| Pick | `Ctrl+Alt+K` | Opens a small picker above other windows with the quick secret names of every connected host, grouped by host. Typing filters by secret or host name, the arrow keys move, Enter or a click copies and closes it, Esc closes it. Losing the focus closes it too |
| Repeat | `Ctrl+Alt+J` | Copies the secret picked last again without opening the picker |

- Only connected hosts are listed: SSHable cannot tell which host a terminal window belongs to, so the picker shows all of them. With no host connected the picker says so.
- While the store is locked (or there is none yet), both shortcuts open the window to unlock it instead.
- Locking forgets the last pick. Turning that host off, removing it or opening another store does too, and Repeat then does nothing until the next pick. While the host reconnects, Repeat waits for it.
- `Ctrl+Alt+L` is not a default because KDE Plasma, Xfce and Cinnamon lock the screen with it.

Change the keys under Settings, Quick Secrets. They are written like `Ctrl+Alt+K` or `Super+Shift+F2`.

### How the Keys Reach SSHable

| Desktop | How |
| --- | --- |
| X11, macOS | SSHable grabs the keys itself. A shortcut another app already grabbed is reported under Settings, Quick Secrets |
| Wayland with the `GlobalShortcuts` portal (KDE Plasma, GNOME 48 and later) | SSHable asks the desktop through the XDG Desktop Portal, offering the keys from settings. The desktop may ask to confirm them and keeps them in its own keyboard settings, where they can be changed later; changing them in SSHable after the first time has no effect there |
| Wayland without the portal (older GNOME, some compositors) | Settings shows the exact commands to bind in the desktop's keyboard settings: `sshable pick` and `sshable repeat` (the AppImage's own path when started from an AppImage) |

`sshable pick` and `sshable repeat` work everywhere: a second launch hands its command to the running SSHable over the single-instance D-Bus name (a socket on macOS) and exits. On macOS the command is `/Applications/SSHable.app/Contents/MacOS/sshable pick`. When SSHable is not running yet, they start it and show the window to unlock.

## Clipboard

- The copy goes to the regular clipboard only, never the primary selection, so a middle click does not paste it.
- It is marked with the `x-kde-passwordManagerHint` type (value `secret`). KDE Klipper honors it on X11 and Wayland; so do clipboard managers that follow it, such as CopyQ and the GNOME Clipboard Indicator extension. A clipboard manager that ignores the hint may still record the secret.
- On macOS it carries the `org.nspasteboard.ConcealedType` type, which clipboard managers that follow [nspasteboard.org](http://nspasteboard.org/) skip.
- After 30 seconds (Settings, Quick Secrets, 5 to 600) SSHable clears the clipboard, but only if it still holds the secret: SSHable keeps a SHA-256 digest of the copy to compare, not the value, so something the person copied afterwards is never wiped. Locking and quitting clear it the same way.
- On Linux the process that copied serves the clipboard, so SSHable keeps the copy alive while it runs. It uses the Wayland data control protocol where the compositor offers it (KDE Plasma, wlroots) and X11 otherwise, which reaches Wayland apps through XWayland on GNOME.
- The value never reaches the web view: the picker sends a host id and a secret id, and the Rust side reads the unlocked store and copies. SSHable's own copy of the value is zeroized after use; the clipboard library's copy that serves the clipboard is not, and is dropped at the clear. #22 reviews this.

Code: `packages/native/src/clipboard.rs` (copy and clear), `packages/native/src/app/` (picker list, copy, repeat), `packages/native/src/shell/shortcuts/` (X11 grab, portal, commands) and `apps/web/src/routes/picker/`.

## Not Checked Here

The automated tests cover storing secrets, the picker list, copy, repeat, forgetting on lock and on turning the host off, and the timed clear (with an in-memory clipboard and a real `sshd`). The portal on GNOME and KDE Wayland and the clipboard manager hints need a desktop session and are checked by hand, as are the shortcuts and the picker's focus on macOS.
