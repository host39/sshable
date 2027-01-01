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

## State and trust boundaries

- **Storage.** Each host has an address, user, authentication settings, and trusted host keys. RSAuth supplies the offline vault. The user opens it with a configured password, hardware key, or optional recovery key. Host data and named secrets travel in the encrypted store. Local preferences and rollback bookkeeping stay with the machine. [Store lifecycle](adr/002-encrypted-store.md) · [Moving the store](moving-the-store.md)
- **Connections.** The native package starts and supervises OpenSSH. Host-key validation, askpass, and the private agent run through the native boundary. OpenSSH control sockets are accessible to the current user. Editing, disabling, or deleting a host must leave its runtime state consistent with its saved settings. [Connection engine](adr/001-connection-engine.md) · [Control path](control-path.md)
- **Locking.** The store locks manually or through available desktop events. Linux uses logind and D-Bus desktop services. Active connections can stay open according to the user's policy. Sign-in and clipboard operations must respect the store's lock state. [Locking](locking.md)
- **Secrets outside the store.** The hardware key handles its own key operations. The picker copies secrets only on user action. The app clears an unchanged copied secret after its timeout and forgets the last selection on lock. Structured logs and error messages exclude secret values. [Hardware keys](adr/003-security-key-client.md) · [Quick secrets](quick-secrets.md)

## Linux verification

Use disposable store files and an isolated OpenSSH server for unlock, error recovery, control-socket reuse, reconnect, and shutdown tests. Verify desktop event handling on actual sessions and hardware sign-in with a physical key. Build the .deb and AppImage in GitHub Actions and verify the .deb installs and starts on the supported Ubuntu releases.

The [issue queue](https://github.com/host39/sshable/issues) tracks outstanding implementation and verification. The documented guarantees still need work on physical FIDO2 validation (#35), lock and connection lifecycle (#68–70, #75), local recovery (#71–74), credential binding (#76), Linux build provenance (#77), and connection status (#78). See the [developer checks](dev.md#checks) for the commands and CI coverage.
