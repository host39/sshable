# SSHable: Native

Shared Rust for the desktop apps in `apps/dca` (Linux) and `apps/dmg` (macOS). Each app holds its configuration and calls `run`.

| Part | Where |
| --- | --- |
| App | `src/shell/`: plugins (single instance, Start at Login, file pickers), the tray, the quick secret shortcuts, the lock triggers; `--hidden` starts without the window. `src/harden.rs`: no core dumps or same-user debuggers; `src/folders.rs`: where files go on each system |
| Settings | `src/settings.rs`: the per-machine settings file (control path, `whileLocked`, `idleLockMinutes`, the store's path) |
| Encrypted store | `src/store/`: create, unlock, lock and change the password of the store file on RSAuth's offline vault ([ADR-002](../../docs/adr/002-encrypted-store.md)), export a copy ([docs](../../docs/moving-the-store.md)); `src/store/pin.rs` keeps the unlocked store out of swap |
| Security keys | `src/fido/`: the CTAP2 client, its USB transport and the software key the tests use ([docs](../../docs/security-keys.md)) |
| Lock triggers | `src/triggers/`: lock before sleep, on screen lock and after idle, from logind and the desktop over D-Bus on Linux and from system notifications on macOS ([docs](../../docs/locking.md)) |
| Hosts and keys | `src/store/host.rs`, `src/store/key.rs`: add, edit, remove and list hosts and their keys; `src/scan.rs`: host keys through `ssh-keyscan` ([docs](../../docs/hosts.md)) |
| Control sockets | `src/control.rs`: the `ControlPath` pattern, its expansion through `ssh -G`, the socket folder and stale sockets ([docs](../../docs/control-path.md)) |
| Window backend | `src/app/`: `App` holds the settings, the store and the connections; `commands.rs` are the commands the web app invokes, `views.rs` what crosses to the web view ([docs](../../docs/window.md)) |
| Connections | `src/connect/`: enable, disable and test a host through a control master, reconnect it after a drop, the askpass and known hosts broker, the private agent and helper mode ([docs](../../docs/connections.md)) |

What differs between the systems sits in `linux.rs` and `macos.rs` files or behind `cfg(target_os)`. macOS calls that need unsafe code are in [packages/macos](../macos/src/lib.rs) ([ADR-004](../../docs/adr/004-macos.md)). This package never depends on an app (`pnpm boundaries`).
