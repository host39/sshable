# ADR-001: System OpenSSH Holds the Connection, SSHable Answers Its Prompts

## Status

Accepted

## Context

When a host is enabled, SSHable signs in once with the stored credentials and keeps a connection open behind a control socket, by default `~/.ssh/sockets/%C` (#12). A plain `ssh` in any terminal must then reach the host through that socket with no password, TOTP code, passphrase or key prompt ([requirements](../product/requirements.md)). Secrets may live only in the encrypted store and in memory while it is unlocked: never in logs, process arguments, child environments or files. The same rule covers quick secrets (#26), which stay available while a host is connected.

The questions from #10: which program owns the connection, how secrets reach it, how hardware keys work, how host keys are checked, and which desktop stack fits a small list window and tray.

Facts checked on 2026-12-19 against the OpenSSH manual pages and sources on the `openssh-portable` default branch (`ssh_config.5`, `ssh.1`, `readpass.c`, `sshconnect2.c`, `PROTOCOL.mux`), crates.io and the [spike](../research/connection-spike.md) on OpenSSH 9.6p1 (Ubuntu 24.04). openssh.org itself was outside the research sandbox's network; its home page lists the 10.x series (10.4, July 2026) as current.

## Decision

### Connection Engine

SSHable runs the system `ssh` as the control master, one child process per enabled host, and never implements SSH itself.

- The terminal's `ssh` reuses a connection only through OpenSSH multiplexing. The socket speaks OpenSSH's own mux protocol (`PROTOCOL.mux`: passenger sessions with passed file descriptors, forwardings, alive checks), which no Rust SSH library serves. A Rust client such as `russh` could hold a connection, but `ssh` in the terminal could not use it.
- The master runs in the foreground of SSHable (`-N -M`, `ControlPersist=no`, no `-f`), in its own session with no terminal, so SSHable sees it exit and owns the reconnect (#18). `ServerAliveInterval=15` and `ServerAliveCountMax=3` detect a dead link within about 45 seconds.
- The master runs with `-F /dev/null` and every option set explicitly, so the person's `~/.ssh/config` cannot change how SSHable signs in. The forced options include `ForwardAgent=no`, `ClearAllForwardings=yes`, `NumberOfPasswordPrompts=1`, `CheckHostIP=no`, `ControlMaster=yes` and the configured `ControlPath`.
- SSHable learns the expanded socket path from `ssh -G` with the same options, checks it with `ssh -O check` and closes it with `ssh -O exit`. A master killed without cleanup leaves its socket behind, and a new master then refuses to listen ("ControlSocket ... already exists, disabling multiplexing", seen in the spike). So before starting a master SSHable runs `-O check`, and when nothing answers it removes the stale socket.
- `%C` is a hash of the local host name, remote host name, port, user and `ProxyJump` (`%l%h%p%r%j`). A terminal `ssh` finds the socket when it uses the same `ControlPath` pattern and resolves to the same host name, port, user and jump host. SSHable shows the `~/.ssh/config` lines that make this true for each host. Jump hosts are out of scope until a host field asks for them.
- Supported OpenSSH: 8.5 or newer on the client, because `KnownHostsCommand` arrived in 8.5 and `SSH_ASKPASS_REQUIRE` in 8.4. Ubuntu 22.04 (8.9), Debian 12 (9.2) and Ubuntu 24.04 (9.6) qualify. DSA keys are not supported, since OpenSSH 10.0 removed them.

### Secrets Reach `ssh` Through SSHable, Never Through Disk

| Secret | Path |
| --- | --- |
| User password | Askpass prompt (`password` or `keyboard-interactive`) |
| TOTP code | Askpass prompt during `keyboard-interactive`; SSHable computes the current code from the stored secret at the moment the server asks |
| Private key | A private agent socket inside SSHable that holds only this host's keys |
| Key passphrase | Never sent to `ssh`: SSHable decrypts the stored key in memory with it and the agent serves the decrypted key |
| FIDO2 PIN | Asked by SSHable's window when the key needs it, used by the agent (below) |
| PKCS#11 PIN | The saved PIN answers the local OpenSSH askpass prompt `Enter PIN for ...` |

- **Askpass.** The master gets `SSH_ASKPASS` pointing at the SSHable binary in helper mode and `SSH_ASKPASS_REQUIRE=force`, with `DISPLAY`, `WAYLAND_DISPLAY` and `SSH_AUTH_SOCK` removed. `ssh` passes every prompt text as the helper's argument and reads the answer from its standard output. The helper holds no secret: it forwards the prompt over a Unix socket in `$XDG_RUNTIME_DIR/sshable/` (directory `0700`) to the running app, which checks the peer with `SO_PEERCRED` (same user, and the peer's parent is a master SSHable started) before it answers. The child environment carries the socket path and, on Linux, a launch identifier for process recovery. It carries no stored credentials.
- **Prompt order.** Servers ask in whatever order their PAM stack or `AuthenticationMethods` sets, so SSHable matches each prompt by its text, not its position: `password` prompts get the password; `Verification code`, `One-time`, `OTP`, `token` and `code` prompts get a fresh TOTP code; `Enter PIN for` gets the PIN. The broker gives each answer at most once per attempt. A repeated password prompt is classified as a rejected password. The broker declines unknown and host-key confirmation prompts. SSHable reports a local failure reason without displaying the prompt text.
- **Agent.** SSHable serves the SSH agent protocol on a private socket per enabled host, in the same `0700` directory, with the host's key and then its passkey when it has one, answering only the master it started (`SO_PEERCRED` process check). The master gets `IdentityAgent=<socket>`, `IdentityFile=none` and `IdentitiesOnly=no`, so `ssh` offers exactly the agent's keys and never reads `~/.ssh/id_*`. The agent runs inside the native process and uses `ssh-key` to parse keys and decrypt passphrase-protected key files.
- **Memory.** The Rust core keeps stored secrets in zeroizing types and clears the decrypted store on lock. The app may hold a separate copy during an active sign-in or security key operation. The web view receives host names, states and secret names.

### Hardware Keys

- **FIDO2 (`sk-ed25519`, `sk-ecdsa`).** The store keeps the key handle (the content of the `id_*_sk` file: credential id, application, flags), the public key and whether the key wants a PIN. OpenSSH's own security key path needs the handle as a file on disk, so instead SSHable's agent signs on the device itself through SSHable's CTAP2 client ([ADR-003](./003-security-key-client.md)). The window shows **Touch Your Key** while the agent waits, and asks for the PIN when the key requires one. Resident keys can be imported from the device. A spike with a real key belongs to #17; without one, tests use a software authenticator and the PR says so.
- **PIV and PKCS#11.** The store keeps the provider library path, the public key, and an optional PIN. OpenSSH gets `PKCS11Provider=<path>` and loads the library. The broker answers a local PIN prompt only when a PIN is saved. Registering a provider requires the current store password or confirmation with an enrolled store security key.

### Host Keys

- When a host is added, **Test Connection** (#16) collects the host keys with `ssh-keyscan`, shows their fingerprints and stores the ones the person accepts (trust on first use). They live in the encrypted store, not in `known_hosts`.
- Every master runs with `UserKnownHostsFile=/dev/null`, `GlobalKnownHostsFile=/dev/null`, `StrictHostKeyChecking=yes` and `KnownHostsCommand` pointing at the SSHable helper, which returns the stored keys over the same checked socket.
- A changed key stops the connection before any secret is offered (the spike saw no askpass call). The row shows **Host Key Changed** with the stored and offered fingerprints. Accepting the new key is an explicit action in the host form; SSHable never accepts one on its own.

### Quick Secrets While Connected

- Quick secrets (#26) live in the same unlocked in-memory store as the sign-in secrets. The picker lists names only; a value is read and copied only on a pick.
- The repeat shortcut remembers which secret was picked (host and secret ids), not a copy of its value, and reads it again from the store. Locking the store or disabling that host forgets the pick.
- On Linux the clipboard is served by the process that owns it, so SSHable keeps serving the copy and clears it by giving up ownership after the timeout, only while it still owns it. Copies use `arboard` directly (the Tauri clipboard plugin does not expose its options) with the `x-kde-passwordManagerHint` exclusion and the regular clipboard only, never the primary selection.
- Global shortcuts: `tauri-plugin-global-shortcut` on X11 (its `global-hotkey` backend is X11 only on Linux); the XDG Desktop Portal `GlobalShortcuts` interface on Wayland where the desktop provides it (#26 calls it with the `zbus` SSHable already uses instead of `ashpd`, which needs another `zbus` major version); elsewhere `sshable pick` and `sshable repeat` commands the person binds in the desktop's own shortcut settings, which reach the running app through the single-instance plugin's D-Bus name (#26). GNOME ships the portal from release 48.
- Lock behavior for live connections stays with #14. An authenticated master can stay open under the default lock setting. A reconnect needs the unlocked store. See [locking](../locking.md) for cleanup behavior.

### Stack

Tauri 2 (2.13 at the time of writing) with a Rust core in `packages/native` and the React list window in `apps/web`, as the template alignment (#13) assumed. Tauri gives the tray, the clipboard and X11 shortcuts as maintained plugins, matches the other host39 apps and keeps secrets in the Rust process, away from the web view. The connection engine adds no Rust SSH, HTTP or database crate.

## Consequences

### Positive

- The terminal works with every OpenSSH feature (sessions, `scp`, `sftp`, forwardings) because the socket is real OpenSSH multiplexing.
- The spike proved the core claim: a `BatchMode=yes` `ssh` in a second shell ran a command through the socket against a host that asks for a password and a TOTP code, and the same command without the socket was refused.
- No secret touches disk, arguments or child environments; the passphrase never leaves SSHable.
- Host keys are pinned in the encrypted store and a change fails closed.

### Negative

- SSHable depends on the system OpenSSH (8.5 or newer) and on prompt texts, which PAM modules word differently. Unknown prompts fail with a local explanation. The broker discards the original prompt text.
- FIDO2 signing reimplements what OpenSSH already does with a handle file, through its own client (ADR-003), and needs a real key to verify.
- The person's terminal must use the same `ControlPath` pattern and resolve the host the same way, or `%C` differs and `ssh` signs in on its own.
- Wayland global shortcuts depend on the desktop; some desktops need a manual binding.

### Neutral

- The helper is the SSHable binary in another mode, so packaging (#21) ships one executable.
- ProxyJump and other per-host OpenSSH options wait for a host field that asks for them.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Rust SSH library (`russh`) as the master | The terminal's `ssh` can only join an OpenSSH mux socket; serving `PROTOCOL.mux` from Rust means reimplementing OpenSSH's session and forwarding handling |
| A pseudo terminal that types answers into `ssh` | Fragile parsing of terminal output, races with banners, and the secret passes through a terminal device; askpass gives the prompt text directly |
| `sshpass` or passing secrets in arguments or the environment | Visible in `/proc`, forbidden by the non-negotiables |
| Writing a decrypted key or a `known_hosts` file, even temporarily | Breaks "no decrypted copy reaches the disk" and leaks host names |
| The system `ssh-agent` loaded by `ssh-add` | Another long-lived process holding keys outside SSHable's lock, and no control over FIDO2 touch prompts |
| `ControlPersist` with `ssh -f` | SSHable would lose the child process and could only poll the socket to notice a drop |
| GTK4 (relm4), egui, iced or Slint for the window | Lighter, but each needs its own tray, clipboard and shortcut work and leaves the shared template; Tauri already covers them for a list window |

## References

- [Spike transcript](../research/connection-spike.md)
- [Requirements](../product/requirements.md)
- Issues #12 (control path), #14 (lock), #16 (hosts), #17 (enable), #18 (reconnect), #26 (quick secrets)
- OpenSSH `ssh_config(5)` (`ControlMaster`, `ControlPath`, `KnownHostsCommand`, tokens), `ssh(1)` (`SSH_ASKPASS_REQUIRE`) and `PROTOCOL.mux`, from `openssh-portable`
- [XDG Desktop Portal GlobalShortcuts](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.GlobalShortcuts.html)
