# Window and Tray

SSHable is a small window and a tray icon, not a full-screen app (#19). The window is the `apps/web` build in the Tauri shell; `packages/native/src/app/` answers its commands and `packages/native/src/shell/tray.rs` keeps the tray current. Screenshots of every screen are in #19.

## Screens

| Store | Shows |
| --- | --- |
| No store file yet | Create Store (a password, said plainly that a forgotten one cannot be reset) and Open Store for a copy from another computer ([moving the store](moving-the-store.md)) |
| Locked | The password, Unlock with [Security Key](security-keys.md) when one was added, Use Recovery Key when one was made (it also sets a new password), and Open Anyway when the file is older than the copy this machine last opened (ADR-002) |
| Unlocked | Hosts, the host form, Keys and Settings |

Until the store is unlocked every path shows the first two screens: host names and addresses are encrypted too.

| Screen | What it does |
| --- | --- |
| Hosts | Search by name, address or user. Filter by connection state. Each row has a switch, and selecting it opens details in a dialog or a side pane in wider windows. Details contains Edit, Test Connection, Retry when applicable, and Remove with confirmation. |
| Add Host, Edit Host | Add walks through Connection, Verify Host and Sign In. Editing opens the settings together in a dialog. Scan and compare host-key fingerprints before trusting keys. You can save unverified hosts disconnected. Test Connection requires a trusted key and closes its test connection when done. |
| Keys | Generate (shows the public key for `authorized_keys`), Import File, a resident key on a [security key](security-keys.md), a PKCS#11 token key, Remove (asked twice). Manage Keys in the host form opens it in place of the form, which keeps what was typed |
| Settings | Control path, When Locked, Lock After Idle, [quick secret](quick-secrets.md) shortcuts and clipboard time, Start at Login, Keys, [Security Keys](security-keys.md), Change, Remove or Set Password, Recovery Key (shown once, when made), Rotate Store Key, Export Store, Open Another Store |
| Quick secret picker | A second, borderless window the pick shortcut opens ([quick secrets](quick-secrets.md)) |

While a host's sign-in waits for its security key, the request appears in the active host dialog or at the top of the workspace. It can ask which key to use, request a touch or PIN, or be cancelled. The tray brings the window up for it.

The window reads the store's state and every host's status once a second while it is open, and at once after each action.

## Turning Hosts On

A switch turns a host on through [connections](connections.md) and remembers it in `settings.json` (`enabled`, host ids, per machine). After each unlock SSHable turns the remembered hosts back on, each on its own thread. A host that fails to come on is turned off again and keeps the reason on its row until it is turned on again. Opening another store turns every host off first, since the ids belong to the old store.

## Tray

| Part | Shows |
| --- | --- |
| Icon | The app icon with a dot: none when no enabled host is connected, green when one is connected, red when an enabled host failed, reconnects or waits for the unlock. The tooltip says the same |
| Menu | Show SSHable, one check item per host (`NAS (Connected)`) to turn it on and off, Lock (Unlock while locked, which opens the window), Quit |

While locked the menu lists no hosts. The tray reads the states once a second and rebuilds the menu only when something changed. Closing the window hides it, and enabled hosts stay connected; Quit closes every connection. On a desktop that shows no tray icons (GNOME without the AppIndicator extension), starting SSHable again shows the window. Only when the tray cannot be made at all does closing the window quit.

On macOS the icon sits in the menu bar and SSHable has no Dock icon. Opening it again from the Finder shows the window. After the picker closes, SSHable hides as a whole, so the keyboard goes back to the app in front before.

## What Reaches the Web View

| Direction | What |
| --- | --- |
| To the web view | Host summaries (whether a password or TOTP secret is stored, never the value), key summaries with public keys, pinned host keys, settings, failures as plain sentences |
| From the web view | Forms: a secret only when the person typed it, sent as keep, clear or set |
| Once | A new recovery key, for the person to write down, after the store password |
| Never | Stored secret values (quick secrets too: the picker sends ids and Rust copies), private keys and file paths: Open Store, Export Store and Import File show the file picker from Rust, which reads and writes the files itself |

Each command runs on a blocking thread, since unlocking takes about a second and a sign-in up to 45, and a security key waits for its touch. The commands are listed in `packages/native/src/app/commands.rs` and typed in `apps/web/src/api.ts`.
