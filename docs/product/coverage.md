# Requirement Coverage

Maps each requirement in [requirements.md](./requirements.md) to the issue that delivers it or a decision. Every row is implemented. FIDO2 keys are tested in software only until someone tries a physical one (#35). Update this table when an issue closes or a requirement changes.

| Requirement | Covered by |
| --- | --- |
| Small list window, not a full-screen app | #19 |
| No server, account, sync or telemetry | Decision; `pnpm boundaries` and `apps/dca/tests/config.rs` (#13) |
| Linux first | #13 to #21 |
| macOS after Linux | #23 ([ADR-004](../adr/004-macos.md)) |
| Add, edit and delete hosts with every credential | #16 |
| Store design: one encrypted file, algorithms, unlock slots | [ADR-002](../adr/002-encrypted-store.md) (#11) |
| Unlock only by password, hardware passkey or the optional recovery key, no backdoor | #14, #15 ([security keys](../security-keys.md), not tried on a physical key yet) |
| How the terminal reuses a connection | [ADR-001](../adr/001-connection-engine.md) (#10) |
| Control socket path, default `~/.ssh/sockets/%C`, configurable | #12 (decided by the owner) |
| Enabled host keeps a socket alive and reconnects on drop | #17, #18 |
| Disabled host removes its socket | #12, #17 |
| Extra named secrets per host in the store | #26 |
| Picker and repeat shortcuts copy a secret while a host is connected, configurable | #26 |
| Clipboard cleared after a timeout, marked sensitive, forgotten on lock | #26, #22 |
| Everything encrypted, secrets only in memory while unlocked | [ADR-002](../adr/002-encrypted-store.md), #14, #22, #32 |
| Copy the store file to another machine | [ADR-002](../adr/002-encrypted-store.md) (format), #20 |
| Linux and macOS packages through GitHub releases | #21, #23 |
| SSH keys stay out of Headquarter | Decision in Headquarter ADR-009 |
