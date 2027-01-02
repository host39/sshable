# Connections

Enabling a host signs in once and keeps an OpenSSH control socket open, so a plain `ssh` to the same host, port and user in any terminal needs no prompt (#17, [ADR-001](adr/001-connection-engine.md)). `packages/native/src/connect/` holds the code; the [control path](control-path.md) names the sockets.

## Enable, Disable, Test, Quit

| Action | What happens |
| --- | --- |
| Enable | The system `ssh` starts as a control master in the foreground (`-N -M`, `-F /dev/null`, every option set by SSHable). SSHable answers its prompts and waits until the socket answers `ssh -O check`, at most 45 seconds. Then it wipes the secrets it handed out: an authenticated master needs none |
| Disable | `ssh -O exit`, a kill when the master has not left after 3 seconds, and the socket is removed. A host still signing in is cancelled |
| Test Connection | The same sign-in on a socket of its own in the runtime folder, closed right after. `Body::draft` builds the host from the form without saving, so a new host can be tested first |
| Quit | Every master is closed and every socket removed |

A host keeps its master until it is disabled or the app quits, and SSHable reconnects it when it drops.

## Reconnecting

A watcher thread looks at every enabled host once a second (#18):

| Sign | What SSHable does |
| --- | --- |
| The master exits: a server restart, a crash, or its keep-alives giving up (`ServerAliveInterval=15`, `ServerAliveCountMax=3`, about 45 seconds of silence) | Removes the old socket and signs in again at the same path |
| The machine woke from sleep (the wall clock ran ahead of the monotonic clock), or the network changed: the routes and addresses in `/proc/net` on Linux, the interfaces' addresses on macOS (another network, a VPN) | Runs `true` on each host through its socket. No answer in 10 seconds means the link is dead: the master is stopped and SSHable signs in again. Waiting hosts retry at once |
| Unlock | Probes live connections and wakes pending hosts. Stopped hosts stay stopped |
| Retry or a change to a host’s sign-in settings | Restarts the retry budget for that host only |

Each reconnect reads the host from the unlocked store again, so an edited password is used. After a TOTP sign-in SSHable waits for the next code period, since servers often refuse a code they have seen.

| Row | When |
| --- | --- |
| Connected | The master answers |
| Reconnecting | Signing in again, or waiting 2, 4, 8 or 16 seconds after a failure; the last reason is shown |
| Failed, retrying | Five reconnects failed: the last reason is shown and SSHable tries every 5 minutes until the host is turned off |
| Failed | The server refused the sign-in, the host key changed, or the retry limit was reached after sending a secret. SSHable waits for Retry or a change to that host’s sign-in settings |
| Touch Your Key, Enter PIN | The sign-in waits for the person at the host's security key |
| Locked | The connection dropped while the store was locked (`whileLocked: keepOpen`, the owner's default in #14). It reconnects after the unlock |

The socket path never changes, so a terminal's `ssh` works again as soon as the row shows Connected.

## How Secrets Reach `ssh`

| Secret | Path |
| --- | --- |
| Password | The askpass helper, for a `password` prompt (`keyboard-interactive` or `password`) |
| TOTP code | The askpass helper: SSHable computes the current code (RFC 6238, SHA-1, SHA-256 or SHA-512) when the server asks |
| Key file and its passphrase | A private agent socket that serves only this host's keys, decrypted in memory; `ssh` never sees the passphrase or the key |
| FIDO2 security key | The same agent signs on the connected device, after a touch and the PIN when the key wants it ([security keys](security-keys.md)). Such a sign-in may take 110 seconds instead of 45 |
| PKCS#11 token | `PKCS11Provider`; the PIN answers the `Enter PIN for` prompt. On macOS use an RSA key: Apple's `ssh` (seen in 9.9p2, macOS 15) fails to sign with an elliptic curve key on a token |
| Host keys | `KnownHostsCommand` returns the pinned keys; `known_hosts` files are never read or written |

The helper is the SSHable binary itself: started by `ssh` with `SSHABLE_BROKER` set, it forwards the prompt to the running app over `broker.sock` in `$XDG_RUNTIME_DIR/sshable` (`~/.ssh/sshable` on macOS, folder `0700`) and prints the answer. The app answers only processes of the same user whose parent or grandparent is a master it started, and the agent answers only its own master. The child environment carries the socket path and nothing else: `DISPLAY`, `WAYLAND_DISPLAY` and `SSH_AUTH_SOCK` are removed.

Prompts are matched by their words after the `(user@host)` part `ssh` adds, never by their order. Each secret is given once per sign-in: a second password or code prompt means the first answer was wrong, and SSHable stops instead of retrying into a lockout. Passphrase, new password and host key questions are always refused.

The agent is a small synchronous implementation of the three agent messages a client uses (list keys, sign, failure) on `ssh-key`, instead of `ssh-agent-lib`, which needs an async runtime. RSA keys sign with SHA-256 or SHA-512 as asked; plain `ssh-rsa` (SHA-1) is refused, as OpenSSH 8.8 and newer do.

## Failures

| Shown | When |
| --- | --- |
| No host key is pinned | The host has no accepted host key; Test Connection collects them first |
| The host key changed | The server's key is not a pinned one. SSHable stops before any secret is offered and shows the offered fingerprint |
| Wrong password, wrong TOTP code | The server asked again after SSHable answered |
| SSHable declined a prompt | It does not answer that prompt or the host has no matching saved secret |
| The security key did not sign | No key connected, another key, no touch, a blocked PIN or Cancel. SSHable waits for Retry |
| Sign-in ended after sending a secret | The connection ended after SSHable answered a password, code or PIN prompt. A reconnect gets at most one automatic attempt after such a failure |
| SSH stopped before sending a secret | An exit such as an unavailable host or rejected public key, with no broker-supplied password, code or PIN |

A failed sign-in leaves the host off and no socket behind. The host-key fingerprint comes from the public key OpenSSH passes to the known-hosts helper. SSHable discards command output and classifies failures from local observations. Logs record the host ID and a short failure code.

## Not Yet

- Sleep and network changes are detected by polling; listening to logind and NetworkManager over D-Bus would add a dependency for a few seconds less.

## Live Tests

`apps/dca/tests/connect.rs` signs in to a real `sshd` with the SSHable binary as the helper: password, password plus TOTP, a key with a passphrase, a SoftHSM PKCS#11 token, FIDO2 keys on a software security key, Test Connection, quitting and the failures above. The reconnect tests kill the master, cut `127.0.0.2:2222` off with an `iptables` rule (`sudo -n`) and drop a connection while the store is locked, and check that the socket comes back at the same path. Each test checks that a terminal `ssh` runs a command through the socket with no prompt, and that no secret appears in a file, a process argument or a child environment.

```sh
sudo bash scripts/tests/sshd.sh   # throwaway users and an sshd on 127.0.0.1:2222
cargo test -p sshable-dca --test connect -- --ignored
```

The script adds users and a PAM service, so run it only on a disposable machine or CI runner. CI runs both steps.

On macOS `scripts/tests/sshd-macos.sh` takes its place, with macOS's own `ssh` and `sshd`. TOTP and the cut-off network are tested only on Linux: Apple's `sshd` loads no third-party code module for TOTP, and the network test needs `iptables`.

## When SSHable Exits

A normal quit, SIGTERM, SIGINT, or SIGHUP closes the connections that SSHable opened. On Linux, SSHable keeps a private record of each master and checks those records on restart. Before closing an old master, it checks that the process belongs to the recorded instance, even if the process has yet to open a control socket. A terminal's own connection stays open.
