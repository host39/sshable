# ADR-004: macOS Without a Developer Account

## Status

Accepted. Settles #23 and changes three points of earlier decisions: the transport of [ADR-003](./003-security-key-client.md), and the lock triggers and the rule about unsafe code of [ADR-002](./002-encrypted-store.md).

## Context

The owner approved the macOS app on 2026-12-23, without a developer account: no signing identity, no notarization, no App Store. It must be the same small app on the same store file, and macOS has no `/proc`, D-Bus, `hidraw` or runtime folder. SSHable's crates forbid unsafe code, and some macOS calls have no safe wrapper.

Facts checked on 2026-12-23.

## Decision

| Part | Decision |
| --- | --- |
| Apps | One app folder per package format: `apps/dca` for Linux, `apps/dmg` for macOS. Both hold only configuration, icons and a one-line `main`; the app itself is `sshable_native::run` |
| Package | One disk image, macOS 13.3 or newer. It holds Apple silicon and Intel. Its builds and checks are off until shortly before a release ([one switch](../../apps/dmg/README.md#builds-and-checks)). The app carries an ad-hoc signature, which names no one and needs no account: Apple silicon starts nothing without one |
| Presence | A menu bar app: the tray icon in the menu bar, no Dock icon. Opening it again from the Finder shows the window |
| `ssh` | macOS's own OpenSSH, through the same askpass helper, agent and `KnownHostsCommand` |
| Folders | Settings, store and state in `~/Library/Application Support/SSHable`; sockets in `~/.ssh/sshable`, since a socket path holds 104 bytes and `ssh -o` values no space. XDG variables do not count: an app started from the Finder never sees them |
| Locking | The workspace's will-sleep notification, which the sleep waits for, the `com.apple.screenIsLocked` notification, a switch to another user, and the seconds since the last input |
| Debuggers | `PT_DENY_ATTACH` in place of `PR_SET_DUMPABLE` |
| Security keys | IOKit through `hidapi`, opened shared so macOS's own passkey service keeps working. Apple's passkey API needs an entitlement that only a developer account gives |
| Keychain | Not used. The store stays one portable file that opens the same way on both systems |
| Unsafe code | Only in `packages/macos`, a small crate of safe functions over the calls that need it. Every other crate keeps `unsafe_code = "forbid"` |

## Consequences

### Positive

- Almost everything is the same code on both systems, and the macOS half is a few short files.
- The unsafe code sits in one place that a review can read in minutes.

### Negative

- The first start needs the person's consent in System Settings, since macOS cannot check who made the app.
- An ad-hoc signature changes with every build, so macOS treats an update as a new app and may ask again for whatever it remembered.
- `hidapi` compiles a C library into the macOS app, which ADR-003 avoided on Linux.
- SSHable runs the `ssh` that comes with macOS, with its limits: the one in macOS 15 (9.9p2) cannot sign with an elliptic curve key on a PKCS#11 token (`error in libcrypto`), only with an RSA one.
- `com.apple.screenIsLocked` is not documented. If Apple removes it, sleep and idle still lock the store.
- Continuous integration has no person, screen lock, sleep or security key, so those paths are tested only up to the system's notification.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| One desktop folder for both systems, as in the template | The owner wants a folder per package format |
| A Homebrew tap | A second place to publish; releases stay on GitHub |
| Running `ps`, `ioreg` and `netstat` instead of system calls | A process every second, and text formats that change |
| The temporary folder for sockets | macOS cleans it while apps run, and its path is long |

## References

- [Desktop app for macOS](../../apps/dmg/README.md)
- [Locking](../locking.md), [security keys](../security-keys.md), [window](../window.md)
- [Tauri: macOS code signing](https://v2.tauri.app/distribute/sign/macos/)
- Issue #23
