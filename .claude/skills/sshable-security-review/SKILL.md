---
name: sshable-security-review
description: Review changes to SSHable's connection engine, encrypted store, lock triggers, or release packaging against the app's threat model.
---

# SSHable Security Review

Use the [DotMCP security check](https://github.com/atb00ker/dotmcp/blob/main/development/skills/security-check/SKILL.md) for a change and [Review a Project](https://github.com/atb00ker/dotmcp/blob/main/development/skills/review-project/SKILL.md) for a repository review. Start with [Architecture](../../../docs/ARCHITECTURE.md), [ADR-001](../../../docs/adr/001-connection-engine.md), and the threat model in [ADR-002](../../../docs/adr/002-encrypted-store.md).

- Which operations are still running when the store locks? Which credentials can they hold, when does cancellation finish, and what happens when a hardware or OS operation stalls?
- If SSHable quits, receives a termination signal, or crashes here, what happens to its SSH children, control sockets, and temporary files? Does restart preserve terminal-owned connections?
- How many times can the server receive the same password, code, or PIN after a failed sign-in, including after unlock, a network change, or editing a different host?
- Which files beside the store can prevent a valid unlock? Does the window name the affected file and give a recovery path?
- Can another program replace the store after it was read? What does the app do before unlocking, updating the previous copy, or saving?
- Which displayed text or failure classification came from an SSH server? Keep server text bounded and distinguish it from locally verified events.
- Which protections depend on the Linux desktop, D-Bus service, or permission? Does Settings show unavailable or conditional protection?
- Can a copy made before key rotation or a person at an unlocked window do more than the [ADR-002 threat model](../../../docs/adr/002-encrypted-store.md#threat-model) allows?

Run relevant store and connection regression tests from [CLAUDE.md](../../../CLAUDE.md). For SSH changes, check a delayed sign-in, a one-attempt OpenSSH account, and ordinary server banners in the disposable test fixture where relevant. Keep credentials and user data out of test logs. Record remaining cases that need hardware or a desktop session. Use the [security policy](../../../SECURITY.md) for reporting.
