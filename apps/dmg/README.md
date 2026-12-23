# SSHable: macOS

The Tauri 2 app for macOS (#23, [ADR-004](../../docs/adr/004-macos.md)): the same app as on [Linux](../dca/README.md), from [packages/native](../../packages/native/README.md), as a menu bar app in a disk image.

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

With `make dmg DMG_TARGET=universal-apple-darwin` the disk image holds Intel too, and is in `target/universal-apple-darwin/release/bundle/dmg/`. It needs `rustup target add x86_64-apple-darwin`.

## Builds and Checks

The macOS builds and checks on GitHub are off until shortly before a release, because Mac runners are slow and scarce. A release has no disk image while they are off. To turn them on, set the repository variable `ENABLE_DMG` to `true` (Settings, Secrets and variables, Actions, Variables). It covers Apple silicon and Intel:

- `.github/workflows/release.yml` builds one disk image for both, installs the app from it on both and starts it there, and attaches the image to a published GitHub release.
- The Code quality workflow runs the Rust checks and the connection tests on both.
