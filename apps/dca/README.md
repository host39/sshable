# SSHable: Desktop

The Tauri 2 app for Linux: the `apps/web` build in a small system web view. The app itself is in [packages/native](../../packages/native/README.md), shared with [macOS](../dmg/README.md).

| Part | Where |
| --- | --- |
| Entry point | `src/main.rs`: runs the shared app with this configuration |
| Connection tests | `tests/connect.rs`: sign-ins to a real `sshd`, on Linux and macOS ([live tests](../../docs/connections.md#live-tests)) |
| Configuration | `tauri.conf.json` (identifier, window, Content Security Policy), permissions in `capabilities/` |
| Configuration tests | `tests/config.rs`: one small window, no remote origin in the Content Security Policy, Linux packages only, the `.deb` needs OpenSSH 8.5 and the AppIndicator library |
| Icons | `icons/`, made from `icon.svg` with `pnpm tauri icon icon.svg` (keep the Linux sizes only) |

## Linux Setup

Install the system libraries once (Debian and Ubuntu; see the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for other distributions):

```sh
sudo apt-get install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev file
```

| Command | Does |
| --- | --- |
| `make dev` | Runs the web dev server (:4000) and the app around it, with hot reload |
| `make deb` | Builds the `.deb` and the AppImage into `target/release/bundle/` |

The packages are not signed. `.github/workflows/release.yml` builds them on Ubuntu 22.04 (the oldest supported LTS, so the AppImage runs on its glibc or newer), installs the `.deb` on clean Ubuntu 22.04 and 24.04 images and starts it under Xvfb, and attaches both to a published GitHub release (#21). Pull requests that change the packaging run it too.
