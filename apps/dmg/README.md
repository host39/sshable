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
rustup target add aarch64-apple-darwin
```

| Command | Does |
| --- | --- |
| `make dev` | Runs the web dev server (:4000) and the app around it, with hot reload |
| `make dmg` | Builds the disk image into `target/aarch64-apple-darwin/release/bundle/dmg/` |

`.github/workflows/release.yml` builds the disk image, installs the app from it on macOS 26, starts it there, and attaches the image to a published GitHub release. The Code quality workflow runs the Rust checks and the connection tests on macOS.

## Intel Macs

The app also builds and runs on Intel, but its builds and checks are off until shortly before a release, to save runner time. To turn them on, set the repository variable `INTEL_MACS` to `true` (Settings, Secrets and variables, Actions, Variables). The disk image then holds both architectures, and the tests and the install check also run on an Intel Mac.

Locally, run `rustup target add x86_64-apple-darwin` and `make dmg DMG_TARGET=universal-apple-darwin`. The disk image is then in `target/universal-apple-darwin/release/bundle/dmg/`.
