# Connections

Enabling a host signs in once and keeps an OpenSSH control socket open, so a plain `ssh` to the same host, port and user in any terminal needs no prompt (#17, [ADR-001](adr/001-connection-engine.md)). `packages/native/src/connect/` holds the code; the [control path](control-path.md) names the sockets.

## Enable, Disable, Test, Quit

| Action | What happens |
| --- | --- |
| Enable | The system `ssh` starts as a control master in the foreground (`-N -M`, `-F /dev/null`, every option set by SSHable). SSHable answers its prompts and waits until the socket answers `ssh -O check`, at most 45 seconds. Then it wipes the secrets it handed out: an authenticated master needs none |
| Disable | `ssh -O exit`, a kill when the master has not left after 3 seconds, and the socket is removed. A host still signing in is cancelled |
| Test Connection | The same sign-in on a socket of its own in the runtime folder, closed right after. `Body::draft` builds the host from the form without saving, so a new host can be tested first |
| Quit | Every master is closed and every socket removed |

A host keeps its master until it is disabled or the app quits. A master that drops stays down until #18 adds reconnecting.

## How Secrets Reach `ssh`

| Secret | Path |
| --- | --- |
| Password | The askpass helper, for a `password` prompt (`keyboard-interactive` or `password`) |
| TOTP code | The askpass helper: SSHable computes the current code (RFC 6238, SHA-1, SHA-256 or SHA-512) when the server asks |
| Key file and its passphrase | A private agent socket that serves only this host's key, decrypted in memory; `ssh` never sees the passphrase or the key |
| PKCS#11 token | `PKCS11Provider`; the PIN answers the `Enter PIN for` prompt |
| Host keys | `KnownHostsCommand` returns the pinned keys; `known_hosts` files are never read or written |

The helper is the SSHable binary itself: started by `ssh` with `SSHABLE_BROKER` set, it forwards the prompt to the running app over `broker.sock` in `$XDG_RUNTIME_DIR/sshable` (folder `0700`) and prints the answer. The app answers only processes of the same user whose parent or grandparent is a master it started, and the agent answers only its own master. The child environment carries the socket path and nothing else: `DISPLAY`, `WAYLAND_DISPLAY` and `SSH_AUTH_SOCK` are removed.

Prompts are matched by their words after the `(user@host)` part `ssh` adds, never by their order. Each secret is given once per sign-in: a second password or code prompt means the first answer was wrong, and SSHable stops instead of retrying into a lockout. Passphrase, new password and host key questions are always refused.

The agent is a small synchronous implementation of the three agent messages a client uses (list keys, sign, failure) on `ssh-key`, instead of `ssh-agent-lib`, which needs an async runtime. RSA keys sign with SHA-256 or SHA-512 as asked; plain `ssh-rsa` (SHA-1) is refused, as OpenSSH 8.8 and newer do.

## Failures

| Shown | When |
| --- | --- |
| No host key is pinned | The host has no accepted host key; Test Connection collects them first |
| The host key changed | The server's key is not a pinned one. SSHable stops before any secret is offered and shows the offered fingerprint |
| Wrong password, wrong TOTP code | The server asked again after SSHable answered |
| The server asked "…" | A prompt SSHable does not answer, or a secret the host does not have |
| Refused sign-in | `Permission denied` for another reason, such as a key the server does not accept |
| Cannot be reached | Connection refused, unknown name, timeout, no route |

A failed sign-in leaves the host off and no socket behind. Logs name the host by id and the failure by a short code, never the address, the prompt or `ssh`'s output.

## Not Yet

- FIDO2 security keys (`sk-*`) are refused with a plain message until the agent signs on the device (#35).
- Reconnecting after a drop is #18; what locking the store does to live connections is #14.

## Live Tests

`apps/dap/tests/connect.rs` signs in to a real `sshd` with the SSHable binary as the helper: password, password plus TOTP, a key with a passphrase, a SoftHSM PKCS#11 token, Test Connection, quitting and the failures above. Each test checks that a terminal `ssh` runs a command through the socket with no prompt, and that no secret appears in a file, a process argument or a child environment.

```sh
sudo bash scripts/tests/sshd.sh   # throwaway users and an sshd on 127.0.0.1:2222
cargo test -p sshable-dap --test connect -- --ignored
```

The script adds users and a PAM service, so run it only on a disposable machine or CI runner. CI runs both steps.
