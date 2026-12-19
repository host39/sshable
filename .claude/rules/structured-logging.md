---
paths:
  - "apps/**/*.{rs,ts,tsx}"
  - "packages/**/*.{rs,ts}"
---

# Structured Logging Keys

Logs use stable dot-notation keys so they can be filtered on the message.

## Never Log Secrets

SSHable holds passwords, TOTP secrets, private keys and passphrases. No log line, error message or panic ever contains a secret, a decrypted store value, a host's credentials or the clipboard contents. Host names and addresses are private too: log a host's id, not its name or address.

## Keys

Use `service.area.outcome` as the message:

- Lowercase segments separated by **dots**
- Multi-word segments use **kebab-case** (`native.window.show.failed`, `native.socket.stale-removed`)
- No underscores in keys
- Ids, paths, status codes and errors go in **fields**, never in the key
- **Bounded detail** may follow the key after a space in error messages (`native.settings.invalid control-path`)

## Rust

Log through the `tracing` macros. The message string is the key; context is structured fields with `snake_case` names. Use `%value` for `Display` and `?value` for `Debug`.

```rust
// GOOD
tracing::warn!(error = %error, "native.window.show.failed");
tracing::info!(host_id = %id, "native.connection.ready");

// BAD
tracing::info!("Connected to {address} as {user}");
tracing::debug!(?host, "native.connection.ready"); // Debug of a host prints its secrets
```

`println!`, `eprintln!` and `dbg!` are denied workspace-wide by Clippy. The only exception is an `#[allow(clippy::print_stderr)]` block in a binary that reports a failure before the logger is installed.

Errors shown to the person are plain sentences ("The password is wrong."), not dotted keys.

## Web

`apps/web/src/logging.ts` is the only module allowed to use `console` (Biome `noConsole` enforces this): `log("warn", "web.hosts.load.failed", { error })`.

## Out of Scope

- Test-only panics and assertion messages
- Programming invariant panics (`expect("...")` explaining why a value must exist)
