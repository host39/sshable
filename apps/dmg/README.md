# SSHable: macOS

The Tauri 2 app for macOS (#23, [ADR-004](../../docs/adr/004-macos.md)): the same app as on [Linux](../dap/README.md), from [packages/native](../../packages/native/README.md), as a menu bar app in a disk image.

| Part | Where |
| --- | --- |
| Entry point | `src/main.rs`: runs the shared app with this configuration |
| Configuration | `tauri.conf.json` (disk image, ad-hoc signature, oldest macOS), `Info.plist` (no Dock icon), permissions in `capabilities/` |
| Configuration tests | `tests/config.rs`: the same windows and Content Security Policy as on Linux, a disk image only, no signing identity |
| Icons | `icons/`, made from `icon.svg` (the brand icon on Apple's icon grid) with `pnpm tauri icon icon.svg` (keep `icon.icns` and `icon.png`) |

## Setup

```sh
xcode-select --install
rustup target add aarch64-apple-darwin x86_64-apple-darwin
```

| Command | Does |
| --- | --- |
| `make dev` | Runs the web dev server (:4000) and the app around it, with hot reload |
| `make dmg` | Builds the disk image into `target/universal-apple-darwin/release/bundle/dmg/` |

`.github/workflows/release.yml` builds the disk image, installs the app from it on macOS 15 and 26, starts it there, and attaches the image to a published GitHub release. The Code quality workflow runs the Rust checks and the connection tests on macOS.
