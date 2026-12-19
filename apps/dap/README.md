# SSHable: Desktop

The Tauri 2 app for Linux (macOS later, #23): the `apps/web` build in a small system web view. Shared setup comes from [packages/native](../../packages/native/README.md).

| Part | Where |
| --- | --- |
| Entry point | `src/main.rs`: plugins (single instance) and setup |
| Configuration | `tauri.conf.json` (identifier, window, Content Security Policy), permissions in `capabilities/` |
| Configuration tests | `tests/config.rs`: one small window, no remote origin in the Content Security Policy, Linux packages only |
| Icons | `icons/`, made from `icon.svg` with `pnpm tauri icon icon.svg` (keep the Linux sizes only) |

## Linux Setup

Install the system libraries once (Debian and Ubuntu; see the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for other distributions):

```sh
sudo apt-get install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev file
```

| Command | Does |
| --- | --- |
| `make dev` | Runs the web dev server (:4000) and the app around it, with hot reload |
| `make build` | Builds the `.deb` and the AppImage into `target/release/bundle/` |

The packages are not signed. Releases are GitHub Actions builds attached to GitHub releases (#21).
