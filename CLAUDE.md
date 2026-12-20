# Development Guidance

Before starting a substantial task, check the current [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md) and its linked rules and skills on the default branch. Follow the guidance relevant to the task alongside the user’s latest instructions and this repository’s instructions. If DotMCP is unavailable, use the owner’s reviewed brief and local guidance, and report the access limitation.

SSHable: a small local Linux app (macOS later) that stores homelab SSH credentials in one encrypted file and keeps an OpenSSH control socket open for each enabled host, so `ssh` in the terminal needs no password. No server, no account, no telemetry. A Tauri 2 shell around a Rsbuild/React list window, started from the RustInit template ([docs/dev.md](docs/dev.md) says what applies). Product: [requirements](docs/product/requirements.md). Roadmap: the [GitHub issues](https://github.com/host39/sshable/issues).

## Commands

Run these yourself from the repo root to verify work. Every Rust command needs WebKitGTK ([apps/dap/README.md](apps/dap/README.md#linux-setup)).

| Command | Checks |
| --- | --- |
| `make lint` | rustfmt, Clippy (`-D warnings`), Rust import paths, Biome, markdownlint |
| `make type-check` | `cargo check` (all targets, all features) + `tsc` |
| `make test` | `cargo test --workspace` + TypeScript tests |
| `make boundaries` | Crate dependency rules in `boundaries.config.mjs` |
| `make audit` | Dependency advisories, licenses and sources (`deny.toml`, cargo-deny) + `pnpm audit --prod` |
| `make check` | format + lint + type-check + test + boundaries |
| `make build` | The Linux `.deb` and AppImage |

Run `make check` before considering work done. If a check needs something that is not installed (WebKitGTK, a desktop session), say so instead of skipping it silently. `make dev` opens a window: give it to the person rather than running it.

## Package Map

| Path | Role |
| --- | --- |
| `apps/dap` | Tauri 2 shell for Linux: window, plugins, configuration tests |
| `apps/web` | Rsbuild + React Router UI shown in the shell |
| `packages/native` | Shared Rust for the app: setup now, the store, connections and settings as they arrive |

## Non-Negotiables

- Local only: no server, account, sync or telemetry, and no network traffic except SSH to the person's own hosts. No HTTP clients, servers or databases in the crates (`make boundaries`), no remote origins in the Content Security Policy (`apps/dap/tests/config.rs`), no web fonts or CDNs.
- Secrets (passwords, TOTP secrets, keys, passphrases, quick secrets) live only in the encrypted store and in memory while unlocked. Never in logs, process arguments, child environments, temporary files or plain files (`structured-logging`).
- `apps/` holds only runnable apps; shared code lives in `packages/`, and packages never depend on apps (`make boundaries`). Tauri apps keep their files at the folder root: no `src-tauri`.
- Log with `tracing` macros and dotted keys; no `println!` / `eprintln!` / `dbg!` (Clippy denies them) and no `console.*` outside `apps/web/src/logging.ts` (Biome denies it).
- TypeScript uses alias imports only (no `./` or `../`); Rust uses `crate::` paths (no `super::` outside test modules).
- No backward compatibility before `1.0.0` ([DotMCP compatibility](https://github.com/atb00ker/dotmcp/blob/main/development/rules/COMPATIBILITY.md)): no shims, fallbacks or old store format readers.
- Versions stay where they are until the owner asks for a new one (`version-bump` skill). Releases are GitHub Actions builds attached to GitHub releases, with no signing.

## Claude Code

| Kind | Location |
| --- | --- |
| Rules | `.claude/rules/*.md`, loaded by path |
| Skills | [Local skills](.claude/skills/): brand kit, unDraw illustrations, version bump |
| Permissions | `.claude/settings.json`: checks pre-allowed; installs, updates and `make dev` ask first |

Keep the [pre-push guard](.husky/pre-push) enabled. Follow [DotMCP shipping and branch cleanup](https://github.com/atb00ker/dotmcp/blob/main/development/skills/ship-change/SKILL.md).

## Project Rules

| Rule | Topic |
| --- | --- |
| `import-paths` | TypeScript alias imports; no `./` or `../` |
| `rust-imports` | `crate::` paths; no `super::` outside test modules |
| `structured-logging` | Dotted keys for tracing logs; never log secrets or host details |
| `markdown-title-case` | Title case for Markdown headings |
| `markdown-tables` | Compact Markdown tables: `\| --- \|` separators, no column padding |
| `document-titles` | `SSHable \| <Action>` via `PageTitle` |
| `shared-css-styles` | Shared Tailwind classes in `main.css`, not TS exports |
