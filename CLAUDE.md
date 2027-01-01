# Development Guidance

Before starting a substantial task, check the current [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md) and its linked rules and skills on the default branch. Follow the guidance relevant to the task alongside the user’s latest instructions and this repository’s instructions. If DotMCP is unavailable, use the owner’s reviewed brief and local guidance, and report the access limitation.

SSHable: a small local app for Linux and macOS that stores homelab SSH credentials in one encrypted file and keeps an OpenSSH control socket open for each enabled host, so `ssh` in the terminal needs no password. No server, no account, no telemetry. A Tauri 2 shell for each system around a Rsbuild/React list window, started from the RustInit template ([docs/dev.md](docs/dev.md) says what applies). Product: [requirements](docs/product/requirements.md). Roadmap: the [GitHub issues](https://github.com/host39/sshable/issues).

## Workspace

| Area | Local guidance |
| --- | --- |
| Layers and dependencies | [Package map](docs/dev.md#layout), [shared template parts](docs/dev.md#shared-template) and [boundary checks](boundaries.config.mjs) |
| Connections and store | [Connection engine](docs/adr/001-connection-engine.md), [encrypted store](docs/adr/002-encrypted-store.md), [security key client](docs/adr/003-security-key-client.md) and [macOS](docs/adr/004-macos.md) |
| Desktop and web | [Linux app](apps/dca/README.md), [macOS app](apps/dmg/README.md), [shared Rust](packages/native/README.md) and [window](docs/window.md) |
| Security | [SSHable security review](.claude/skills/sshable-security-review/SKILL.md) for connections, the store, locking and packaging, and the [reporting policy](SECURITY.md) |
| Logs and errors | [Structured logging](.claude/rules/structured-logging.md) |
| Web and assets | [Page titles](.claude/rules/document-titles.md), [shared styles](.claude/rules/shared-css-styles.md), [illustrations](.claude/skills/undraw-illustrations/SKILL.md) and [brand assets](.claude/skills/brand-kit/SKILL.md) |
| Maintenance | [Version files](.claude/skills/version-bump/SKILL.md) and [dependency updates](docs/dependency-updates.md) |

The [package map](docs/dev.md#layout) describes the checkout. Read applicable [path rules](.claude/rules/) for the files you touch. The web dev server uses port 4000.

## Local Checks

Select checks using [DotMCP's verification guidance](https://github.com/atb00ker/dotmcp/blob/main/development/skills/run-checks/SKILL.md) and the repository's [CI path selection](scripts/ci-scope.sh). Run commands from the workspace root. On Linux every Rust command needs WebKitGTK ([setup](apps/dca/README.md#linux-setup)). If something a check needs is not installed (WebKitGTK, a desktop session), say so instead of skipping it silently.

| Change | Commands |
| --- | --- |
| Markdown, rules or skills | `pnpm check:markdown` and `pnpm exec markdownlint ".claude/**/*.md"` for hidden instructions. Verify changed links and examples. |
| Rust | `mkdir -p apps/web/dist`, then `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `bash scripts/lint-rust-imports.sh`, `cargo test --workspace`, `pnpm boundaries` |
| Web | `pnpm check:all`, `pnpm type-check`, `pnpm test`, `pnpm --filter @sshable/web build` |
| Connections against a real `sshd` | `sudo bash scripts/tests/sshd.sh` on a disposable machine, then `cargo test -p sshable-dca --test connect -- --ignored` |
| Integrated workspace or dependency changes | `make check` formats files, runs lint, type checks, tests and boundaries. After a dependency change, `make audit` checks advisories, licenses and sources against [`deny.toml`](deny.toml); the Security workflow runs it too. |

Use `make help` to discover all targets. Consult [platform scope](https://github.com/atb00ker/dotmcp/blob/main/development/rules/PLATFORMS.md) before starting platform work.

After a Biome upgrade, run `pnpm biome migrate --write` if fields are deprecated. Keep the local schema path in `biome.json`.

## SSHable Rules

- Local only: no server, account, sync or telemetry, and no network traffic except SSH to the person's own hosts. No HTTP clients, servers or databases in the crates (`pnpm boundaries`), no remote origins in the Content Security Policy (`apps/dca/tests/config.rs`), no web fonts or CDNs.
- Secrets (passwords, TOTP secrets, keys, passphrases, quick secrets) live only in the encrypted store and in memory while unlocked. Never in logs, process arguments, child environments, temporary files or plain files (`structured-logging`).
- `apps/` holds only runnable apps; shared code lives in `packages/`, and packages never depend on apps (`pnpm boundaries`). Tauri apps keep their files at the folder root: no `src-tauri`.
- Unsafe code stays in `packages/macos`; every other crate forbids it. Code for one system goes behind `cfg(target_os)`, and CI checks both.
- Log with `tracing` macros and dotted keys; no `println!` / `eprintln!` / `dbg!` (Clippy denies them) and no `console.*` outside `apps/web/src/logging.ts` (Biome denies it).
- TypeScript uses alias imports only (no `./` or `../`); Rust uses `crate::` paths (no `super::` outside test modules).
- No backward compatibility before `1.0.0` ([DotMCP compatibility](https://github.com/atb00ker/dotmcp/blob/main/development/rules/COMPATIBILITY.md)): no shims, fallbacks or old store format readers.
- Versions stay where they are until the owner asks for a new one (`version-bump` skill). Releases are GitHub Actions builds attached to GitHub releases, with no signing.

## Local Safeguards

- [Claude permissions](.claude/settings.json) govern local commands. `make dev` opens a window: give it to the person rather than running it. `sshd.sh` adds users and a PAM service, so run it only on a disposable machine.
- Husky runs [staged checks](.husky/pre-commit) and the [push guard](.husky/pre-push). Refresh the cached default after a branch change with `git remote set-head origin --auto`. The [local deletion helper](scripts/delete-merged-branch) requires verified ancestry. Follow [DotMCP shipping](https://github.com/atb00ker/dotmcp/blob/main/development/skills/ship-change/SKILL.md) for rebased changes.
