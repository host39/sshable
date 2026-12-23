# Architecture Decision Records

This directory captures significant technical decisions for the project. Each ADR records **why** a choice was made, not how it is implemented today.

To add a new ADR:

1. Copy `000-template.md` to a new file with the next number in sequence (for example `004-my-decision.md`).
2. Fill in the sections and set the status.
3. Update the status of any ADRs this one supersedes.

## Index

| ADR | Decision |
| --- | --- |
| [001](./001-connection-engine.md) | System OpenSSH holds the connection as control master; SSHable answers its prompts through askpass, a private agent and `KnownHostsCommand`; Tauri 2 stack confirmed (#10) |
| [002](./002-encrypted-store.md) | One encrypted store file on RSAuth's vault, kept offline: password and hardware key slots, Argon2id at 128 MiB, one padded sealed body, atomic writes, rollback memory per machine (#11) |
| [003](./003-security-key-client.md) | A small CTAP2 client of SSHable's own for unlocking and signing with FIDO2 keys, tested against a software key (#15, #35) |
| [004](./004-macos.md) | macOS as a menu bar app in a disk image without a developer account, the same app and store file as on Linux, unsafe calls in one small crate (#23) |
