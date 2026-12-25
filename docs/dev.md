# Working on SSHable

SSHable is a local desktop app for Linux and macOS with no server. It follows the shared [RustInit template](https://github.com/atb00ker/template-rust-init) where the template applies to a desktop app, and the [DotMCP development rules](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md).

## Layout

| Path | Role |
| --- | --- |
| `apps/dca` | `sshable-dca` + `@sshable/dca`: the Tauri 2 shell for Linux, short for desktop computer application ([README](../apps/dca/README.md)) |
| `apps/dmg` | `sshable-dmg` + `@sshable/dmg`: the Tauri 2 shell for macOS ([README](../apps/dmg/README.md)) |
| `apps/web` | `@sshable/web`: the Rsbuild and React UI the shells show (the small list window) |
| `packages/native` | `sshable-native`: shared Rust for the apps ([README](../packages/native/README.md)) |
| `packages/macos` | `sshable-macos`: the macOS calls that need unsafe code, empty on Linux ([ADR-004](adr/004-macos.md)) |

`apps/` holds only runnable apps and `packages/` the shared code. One Cargo workspace at the root covers all crates, and every crate builds on both systems; on Linux every Rust command needs WebKitGTK ([setup](../apps/dca/README.md#linux-setup)).

## Checks

| Command | Checks |
| --- | --- |
| `make test` | `cargo test --workspace` + TypeScript tests |
| `make check` | Format, lint (rustfmt, Clippy with `-D warnings`, Rust import paths, Biome, markdownlint), type-check, test and boundaries (`boundaries.config.mjs`) |
| `make audit` | Dependency advisories, licenses and sources (`deny.toml`, cargo-deny) + `pnpm audit --prod` |

The connection tests need a real `sshd` and are ignored by default: `sudo bash scripts/tests/sshd.sh` starts one with throwaway users on a disposable machine (`sshd-macos.sh` on macOS), then `cargo test -p sshable-dca --test connect -- --ignored` runs them ([connections](connections.md#live-tests)).

CI (`.github/workflows/code-quality.yml`) skips what a change cannot affect (`scripts/ci-scope.sh`), and runs the web and Markdown checks on a small runner and the Rust checks with WebKitGTK on Ubuntu and on macOS, both including the connection tests against a local `sshd`. The Security workflow (`.github/workflows/security.yml`) runs cargo-deny, `pnpm audit --prod` and zizmor on every pull request and weekly. Husky runs Biome and rustfmt on staged files before a commit and refuses to delete `main` or the default branch on push. [Dependency updates](dependency-updates.md) do not wait before `1.0.0`.

## Shared Template

| Template part | Here |
| --- | --- |
| Cargo workspace, `apps/` and `packages/`, rustfmt, Clippy with `-D warnings`, Rust import lint, boundaries | Applies |
| Web app (Rsbuild, React Router, Tailwind), Biome, markdownlint, TypeScript alias imports | Applies |
| Tauri desktop shell (`apps/dca`, `packages/native`) | Applies, confirmed by [ADR-001](adr/001-connection-engine.md), with a folder of its own for macOS (`apps/dmg`, [ADR-004](adr/004-macos.md)); one root Cargo workspace instead of the template's separate native workspace, since there is no server to keep free of WebKitGTK |
| Husky hooks, Claude rules, version bump, brand kit layout (`docs/brand/` once a kit exists) | Applies |
| GitHub Actions CI | Applies; releases are GitHub Actions builds attached to GitHub releases (#21), with no signing |
| API server (`apps/api`), HTTP contracts (`packages/contracts`), middleware, logger crate | Not applicable: no server |
| PostgreSQL, `packages/core` and `packages/database`, migrations, seed, Docker Compose | Not applicable: the store is one encrypted local file (#11) |
| Bruno API tests, OpenAPI, environment files | Not applicable: no HTTP API |
| Android shell (`apps/apk`) | Not applicable: Linux and macOS only |
| RSAuth accounts | Not applicable: no accounts; the store may reuse RSAuth's offline vault (#11) |
