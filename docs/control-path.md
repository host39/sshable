# Control Path

Each enabled host keeps an OpenSSH control socket open ([ADR-001](adr/001-connection-engine.md)). The control path setting is the `ControlPath` pattern that names those sockets. A terminal `ssh` reuses SSHable's connection when its own `ControlPath` uses the same pattern.

## Setting

| Setting | Default | Where |
| --- | --- | --- |
| `controlPath` | `~/.ssh/sockets/%C` | `$XDG_CONFIG_HOME/sshable/settings.json` (or `~/.config/sshable/settings.json`; on macOS `~/Library/Application Support/SSHable/settings.json`), a per-machine file outside the encrypted store ([ADR-002](adr/002-encrypted-store.md)) |

One pattern serves every host. A host has no override of its own until a host needs one.

Use an absolute path, a path starting with `~/`, or a filename such as `%h.socket`. A filename alone is saved under `~/.ssh/sockets/` so every terminal can find the same socket. The pattern accepts these OpenSSH tokens:

| Token | Meaning |
| --- | --- |
| `%C` | OpenSSH's hash of the local host name, remote host, port, user and jump host |
| `%h` | Remote host name |
| `%n` | Host name as given |
| `%p` | Port |
| `%r` | Remote user |
| `%u` | Local user |
| `%d` | Local home directory |
| `%i` | Local numeric user ID |
| `%k` | Host key alias or original host name |
| `%l` | Local host name |
| `%L` | Local host name without its domain |
| `%%` | A literal `%` |

Include a connection token such as `%h`, `%p`, `%r`, or `%C`. SSHable rejects a path that would put two configured hosts on the same socket when the store is open. It also checks for conflicts when starting a connection. Add `%p` or `%r` if hosts share an address. Spaces, quotes, backslashes, `#` and `$` are refused.

## Terminal Setup

SSHable never edits `~/.ssh/config`. Add these lines yourself, with the same pattern as the setting:

```sshconfig
Host *
    ControlPath ~/.ssh/sockets/%C
```

Then connect with the host, port and user stored in SSHable, for example `ssh -p 2222 alice@example.org`. `%C` hashes those three values, so a different host name for the same machine (an alias that resolves elsewhere, or an IP address instead of the name) gets a different socket and signs in on its own.

`%C` also hashes this computer's own name. A Mac without a fixed host name can take one from the network it joins, and an open socket is then not found until the host is enabled again. Set a fixed name with `sudo scutil --set HostName <name>`, or use a pattern without `%C`, such as `~/.ssh/sockets/%r@%h:%p`.

## Socket Handling

- OpenSSH expands the pattern: SSHable asks `ssh -G` with the master's options, so the path always matches what a terminal `ssh` computes.
- The socket folder is created with mode `0700` when missing. A folder that belongs to another user or that the group or others can write to is refused.
- Before a master starts, a socket that no master answers on (`ssh -O check`) is removed, such as one left by a crash. Disabling a host or quitting removes its socket after the master stops. Anything at the path that is not a socket is left alone and reported.
- A Unix socket path holds at most 107 bytes on Linux and 103 on macOS, and the master first listens on the path plus 17 characters. SSHable rejects an expanded path that leaves insufficient room for the temporary suffix. Choose a shorter directory or filename.
- Nothing but the socket is written to the folder: no secret, key or host file.
