# SSHable Idea

SSHable is for someone who regularly connects to machines they administer.
Remembering each address, username, credential and second factor interrupts
otherwise simple terminal work. The tool keeps those details in a portable
encrypted vault on the user's own computer and prepares connections to the
hosts they explicitly enable.

## What success looks like

- After unlocking, add a host, check its identity and enable it. A regular
  OpenSSH invocation can reuse the resulting connection. The app shows
  whether it is ready, reconnecting or waiting for the user.
- Reuse shared credentials by reference and keep secrets and host details
  hidden on lock. A lost password can only be recovered through a method
  the owner set up earlier or an accessible backup.
- Keep a small tray or menu bar utility suitable for daily use. Linux was
  the first target. The current native app also supports macOS. Lock
  triggers and desktop integration depend on platform capabilities.

## Boundaries

One local operating-system account owns the vault. No service, remote account
or synchronization is necessary. A terminal still uses standard OpenSSH.
The vault must respect the owner's lock policy and must not silently accept
a changed server identity. The precise behaviors and platform limits are in
[FEATURE.md](FEATURE.md). Component and trust boundaries are in
[ARCHITECTURE.md](ARCHITECTURE.md).
