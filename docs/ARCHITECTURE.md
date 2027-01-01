# SSHable Architecture

[Idea](product/idea.md) · [Requirements](product/requirements.md) · [Coverage](product/coverage.md) · [Decisions](adr/README.md)

SSHable is a local desktop tool for people who manage their own SSH hosts. The app starts OpenSSH control masters for enabled hosts. A terminal reuses those connections through per-user control sockets. One portable encrypted file holds host details and credentials.

## Priorities

1. Bind each credential to the intended host and operation.
2. Keep terminal sessions usable according to the user's lock policy. A locked store cannot start a new sign-in.
3. Show the actual connection and lock status so the user knows when to intervene.
4. Use system SSH and desktop services to keep the application small.

## Components

| Component | Responsibility |
| --- | --- |
| [Linux shell](../apps/dca/README.md) | Starts Tauri on Linux and packages the desktop app |
| [macOS shell](../apps/dmg/README.md) | Runs the same app in the macOS menu bar |
| [React UI](../apps/web/package.json) | Hosts, settings, unlock, and the secret picker through local Tauri commands |
| [Native package](../packages/native/README.md) | Application state, encrypted storage, SSH supervision, desktop events, and command handlers |
| [macOS package](../packages/macos) | Isolates platform calls that require unsafe Rust |
| System OpenSSH | Authenticates to hosts and maintains the control masters that terminal clients reuse |

The UI is bundled into each desktop shell. Shared packages never import an app. The workspace enforces this through its [dependency boundaries](../boundaries.config.mjs). SSHable has no service, account, cloud sync, or telemetry.

## State and Trust Boundaries

| Boundary | What SSHable checks |
| --- | --- |
| Webview and native commands | The bundled UI sends local requests. Rust verifies store state, authorization, host inputs, and whether a request may use saved credentials. Credential enrollment requires the existing password or approval from an enrolled security key. Resetting a password through Recovery requires the existing recovery key. |
| Store and local state | RSAuth validates and opens the encrypted store. Local history remembers the last accepted key ID and epoch. The app checks for file replacement before opening or saving. A user can export the version already in memory. |
| Previous copy | Recovery requires an explicit selection and a valid credential. The app checks both files before replacing the primary and keeps the damaged original beside it. |
| Local helpers and SSH | OpenSSH verifies pinned host keys. The broker and signing agent verify local peer identity. Reusing stored credentials with an added host key requires confirmation in Rust. Connection failures use local broker events and the locally calculated fingerprint of the offered host key. |
| Runtime and lock state | The app cancels pending sign-ins on lock and waits briefly for cleanup. The default can keep established terminal sessions open. Linux checks process identity before cleaning up an old master. |
| Clipboard and logs | Quick-secret copies require user action. The app clears an unchanged copy on expiry and clears the last selection on lock. Logs exclude credential values and raw SSH diagnostics. |

The local user can use their existing terminal sessions while the store is locked under the default policy. An unlocked desktop can use the app's configured quick-secret actions. These are documented capabilities. [Threat model](adr/002-encrypted-store.md#threat-model) · [Locking](locking.md) · [Connections](connections.md) · [Moving the store](moving-the-store.md)

A sync tool that ignores the store's advisory lock can still race the final file replacement. A hardware or OS call can also outlast the app's cancellation wait. Keep active stores outside folders with competing writers and check the desktop lock status for the current session.

A PKCS#11 provider is a local library that OpenSSH loads as code. The user must trust the library and the account that maintains it. [Token keys](hosts.md) · [Provider registration review](https://github.com/host39/sshable/issues/114)

## Linux Verification

GitHub Actions runs the native and frontend checks, disposable OpenSSH connection tests, and dependency and workflow audits. Release CI verifies the downloaded AppImage tools before using them in a network-isolated build. It installs the .deb on Ubuntu 22.04 and 24.04 and checks graceful shutdown. The live OpenSSH suite verifies cleanup with an authenticated master and exercises credential use, host-key changes, retries, and lock cancellation. Private D-Bus fixtures cover lock-signal handling and logind owner changes. [Developer checks](dev.md#checks) · [Release workflow](../.github/workflows/release.yml)

The remaining environment and owner checks are tracked in [physical FIDO2 validation](https://github.com/host39/sshable/issues/35), [desktop lock validation](https://github.com/host39/sshable/issues/75), [OpenSSH version and platform coverage](https://github.com/host39/sshable/issues/79), [repository security settings](https://github.com/host39/sshable/issues/80), and [owner-controlled defense in depth](https://github.com/host39/sshable/issues/44).
