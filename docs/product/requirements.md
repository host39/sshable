# Requirements

## The Product

SSHable is a small desktop app for people who run a homelab. The person adds each machine once with everything needed to sign in. When they switch a host on, SSHable signs in with the stored credentials and keeps the connection open behind a socket file. From the terminal, `ssh` uses that socket and never asks for a password, code or key. Switching the host off closes the connection and removes the socket.

The window is a short list of hosts, not a full-screen app. Each row shows the host, whether it is enabled, and its state (for example Connected or Reconnecting).

## Local Only

- SSHable has no server, no account, no cloud sync and no telemetry. The only network traffic is the SSH connections to the person's own hosts.
- Linux first. macOS follows once Linux works. No other platforms are planned.

## Hosts

- Add, edit and delete hosts from the list.
- For each host, store its address (host and port), the user, the user's password, the TOTP secret (SSHable generates the current code at sign-in), the SSH private key and its passphrase, which key to use when several are stored, and the hardware security key the host needs.
- Hosts sign in differently, so every credential is optional.

## Unlock

- The store is locked until the person unlocks it with the store password or a hardware passkey they touch. There is no other way in.
- There is no recovery backdoor. Losing the password and every registered hardware key means the store cannot be opened, and the app says so when the store is created.

## Connections

- Enabling a host signs in with its stored credentials, creates its socket file and shows Connected.
- While a host stays enabled, SSHable keeps the connection alive. If it drops, SSHable reconnects on its own and shows what is happening.
- Disabling a host closes the connection and removes its socket file.
- With the socket file, `ssh` in the terminal connects without any password or prompt. The owner is providing an example of the socket file; its exact format and how the terminal points at it are decided from that example (#3).

## Encryption

- Everything in the store is encrypted, including host names and addresses. Nothing can be read without unlocking.
- Use the highest practical standard: a memory-hard password key derivation, modern authenticated encryption with 256-bit keys, audited libraries and no homemade cryptography.
- Decrypted secrets live only in memory while the store is unlocked and are wiped when it locks. No decrypted copy, temporary file or log line ever reaches the disk.
- Socket files can be reached only by the person's own user.

## Portable Store

- All of the data is in one file. The person can copy it to another machine and open it there with the same password or hardware passkey.

## Related Projects

Headquarter never stores SSH keys and has no SSH or shell access ([Headquarter ADR-009](https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md)). SSH credentials belong in SSHable, a separate app on the person's own computer.

## Open Questions

- The socket file format and how the terminal uses it, pending the owner's example (#3).
- When the store locks on its own: on idle, on sleep, on screen lock, or only on demand (#6).
- Whether enabled connections stay up when the window is closed, for example from a tray icon, or end when the app quits (#3, #7).
