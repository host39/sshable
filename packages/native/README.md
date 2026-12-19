# SSHable: Native

Shared Rust for the desktop app in `apps/dap`. The app is a thin shell that adds its plugins and calls in here.

| Part | Where |
| --- | --- |
| App setup | `src/lib.rs`: logging and showing the main window |
| Settings | `src/settings.rs`: the per-machine settings file |
| Control sockets | `src/control.rs`: the `ControlPath` pattern, its expansion through `ssh -G`, the socket folder and stale sockets ([docs](../../docs/control-path.md)) |

Put the code the app's features need here (the encrypted store, connections, settings, commands the web app invokes) and keep window and tray wiring in `apps/dap`. This package never depends on an app (`make boundaries`).
