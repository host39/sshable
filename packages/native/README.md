# SSHable: Native

Shared Rust for the desktop app in `apps/dap`. The app is a thin shell that adds its plugins and calls in here.

| Part | Where |
| --- | --- |
| App setup | `src/lib.rs`: logging and showing the main window |

Put the code the app's features need here (the encrypted store, connections, settings, commands the web app invokes) and keep window and tray wiring in `apps/dap`. This package never depends on an app (`make boundaries`).
