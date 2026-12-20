# Working on SSHable

SSHable is a local Linux desktop app with no server (macOS later, #23). It follows the shared [RustInit template](https://github.com/atb00ker/template-rust-init) where the template applies to a desktop app, and the [DotMCP development rules](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md).

## Layout

| Path | Role |
| --- | --- |
| `apps/dap` | `sshable-dap` + `@sshable/dap`: the Tauri 2 shell for Linux ([README](../apps/dap/README.md)) |
| `apps/web` | `@sshable/web`: the Rsbuild and React UI the shell shows (the small list window) |
| `packages/native` | `sshable-native`: shared Rust for the app ([README](../packages/native/README.md)) |

`apps/` holds only runnable apps and `packages/` the shared code. One Cargo workspace at the root covers both crates; every Rust command needs WebKitGTK ([setup](../apps/dap/README.md#linux-setup)).

## Checks

| Command | Checks |
| --- | --- |
| `make lint` | rustfmt, Clippy (`-D warnings`), Rust import paths, Biome, markdownlint |
| `make type-check` | `cargo check` (all targets, all features) + `tsc` |
| `make test` | `cargo test --workspace` + TypeScript tests |
| `make boundaries` | Crate dependency rules in `boundaries.config.mjs` |
| `make audit` | Dependency advisories, licenses and sources (`deny.toml`, cargo-deny) + `pnpm audit --prod` |
| `make check` | format + lint + type-check + test + boundaries |
| `make ci` | The same checks without writes |

The connection tests need a real `sshd` and are ignored by default: `sudo bash scripts/tests/sshd.sh` starts one with throwaway users on a disposable machine, then `cargo test -p sshable-dap --test connect -- --ignored` runs them ([connections](connections.md#live-tests)).

CI (`.github/workflows/ci.yml`) runs the web and Markdown checks on a small runner and the Rust checks with WebKitGTK on Ubuntu, including the connection tests against a local `sshd`. The Security workflow (`.github/workflows/security.yml`) runs cargo-deny, `pnpm audit --prod` and zizmor on every pull request and weekly. Husky runs Biome and rustfmt on staged files before a commit and refuses to delete `main` or the default branch on push.

## Shared Template

| Template part | Here |
| --- | --- |
| Cargo workspace, `apps/` and `packages/`, rustfmt, Clippy with `-D warnings`, Rust import lint, boundaries | Applies |
| Web app (Rsbuild, React Router, Tailwind), Biome, markdownlint, TypeScript alias imports | Applies |
| Tauri desktop shell (`apps/dap`, `packages/native`) | Applies, Linux only, confirmed by [ADR-001](adr/001-connection-engine.md); one root Cargo workspace instead of the template's separate native workspace, since there is no server to keep free of WebKitGTK |
| Husky hooks, Claude rules, version bump, brand kit layout (`docs/brand/` once a kit exists) | Applies |
| GitHub Actions CI | Applies; releases are GitHub Actions builds attached to GitHub releases (#21), with no signing |
| API server (`apps/api`), HTTP contracts (`packages/contracts`), middleware, logger crate | Not applicable: no server |
| PostgreSQL, `packages/core` and `packages/database`, migrations, seed, Docker Compose | Not applicable: the store is one encrypted local file (#11) |
| Bruno API tests, OpenAPI, environment files | Not applicable: no HTTP API |
| Android (`apps/apk`) and iOS (`apps/ios`) shells | Not applicable: Linux first, then macOS only |
| RSAuth accounts | Not applicable: no accounts; the store may reuse RSAuth's offline vault (#11) |
