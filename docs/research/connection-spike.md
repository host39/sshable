# Connection Spike (ADR-001)

Throwaway spike for [ADR-001](../adr/001-connection-engine.md), run on 2026-12-19 on Ubuntu 24.04 with OpenSSH 9.6p1. It is a record of what was tried, not product code. Python stands in for SSHable's Rust core.

## Setup

- A local `sshd` on `127.0.0.1:2222` with `AuthenticationMethods keyboard-interactive` and a PAM stack of `pam_unix` (password) then `pam_google_authenticator` (TOTP), for a throwaway user `homelab`.
- `broker.py` plays SSHable: it reads the password and TOTP secret on standard input (in the app they come from the unlocked store), listens on a `0700` directory under `$XDG_RUNTIME_DIR`, starts the master and answers prompts only for processes whose parent (or grandparent, for the shell that runs `KnownHostsCommand`) is that master.
- `askpass.py` plays the SSHable binary in helper mode for both `SSH_ASKPASS` and `KnownHostsCommand`. It holds no secret.
- The host key came from `ssh-keyscan` when the host was "added".

## Results

Master start, as logged by the broker. The prompts arrived in the server's order and were matched by text:

```text
broker: answered known
broker: answered known
broker: answered ask '(homelab@127.0.0.1) Password: '
broker: answered ask '(homelab@127.0.0.1) Verification code: '
```

A second shell with no askpass and `BatchMode=yes`, so any prompt would fail:

```text
$ ssh -F /dev/null -o BatchMode=yes -o ControlMaster=no -o ControlPath='~/.ssh/sockets/%C' -p 2222 homelab@127.0.0.1 'echo "ran as $(id -un) on $(hostname)"'
ran as homelab on vm
$ ssh ... -O check homelab@127.0.0.1
Master running (pid=2630)
$ ssh -F /dev/null -o BatchMode=yes -o ControlPath=none ... homelab@127.0.0.1 true
homelab@127.0.0.1: Permission denied (keyboard-interactive).
```

The socket was `srw-------` in a `drwx------` `~/.ssh/sockets`, and `ssh -G` printed the same expanded path the master used.

Other checks:

- `ssh -O exit` closed the master and removed the socket.
- A wrong stored host key: the master stopped with `REMOTE HOST IDENTIFICATION HAS CHANGED` and the broker received no password or code prompt.
- `kill -9` on the master left the socket file behind. The next master printed `ControlSocket ... already exists, disabling multiplexing`, so SSHable must remove a socket that fails `-O check` before it starts a master.
- Key sign-in: an `ed25519` key with a passphrase, decrypted and loaded into an agent on a private socket (the system `ssh-agent` standing in for SSHable's in-process agent), with `IdentityAgent=<socket>`, `IdentityFile=none` and `IdentitiesOnly=no` on the master. The terminal `ssh` again ran a command through the socket with no prompt. The spike decrypted the key through a temporary copy for speed; the app decrypts in memory with `ssh-key`.

Not covered: FIDO2 and PKCS#11 keys (no device in the sandbox; #17 covers them).

## Master Options

```text
ssh -F /dev/null -N -M
  -o ControlPath=~/.ssh/sockets/%C -o ControlPersist=no
  -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null
  -o KnownHostsCommand="<helper> --known %H %p" -o StrictHostKeyChecking=yes
  -o PreferredAuthentications=keyboard-interactive,password
  -o ServerAliveInterval=15 -o ServerAliveCountMax=3
  -o ForwardAgent=no -o ClearAllForwardings=yes
  -p <port> -l <user> <host>
environment: SSH_ASKPASS=<helper> SSH_ASKPASS_REQUIRE=force SSHABLE_BROKER=<socket>
             (DISPLAY, WAYLAND_DISPLAY and SSH_AUTH_SOCK removed)
```

## Scripts

`broker.py`:

```python
"""Spike stand-in for SSHable: holds secrets in memory, starts the control
master, answers askpass and KnownHostsCommand over a private Unix socket."""
import base64, hashlib, hmac, os, socket, struct, subprocess, sys, threading, time

host, port, user = sys.argv[1], sys.argv[2], sys.argv[3]
password, totp_secret = sys.stdin.readline().rstrip("\n"), sys.stdin.readline().rstrip("\n")
known = open(sys.argv[4]).read()  # host key lines captured when the host was added

def totp(secret):
    key = base64.b32decode(secret)
    msg = struct.pack(">Q", int(time.time()) // 30)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

run = os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "sshable-spike")
os.makedirs(run, mode=0o700, exist_ok=True)
path = os.path.join(run, "broker.sock")
if os.path.exists(path): os.unlink(path)
srv = socket.socket(socket.AF_UNIX); srv.bind(path); os.chmod(path, 0o600); srv.listen()
master = None

def ppid(pid):
    return int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1])

def serve():
    while True:
        c, _ = srv.accept()
        pid, uid, _ = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        req = c.recv(4096).decode()
        # Only children of the master we started may ask.
        if uid != os.getuid() or master is None or master.pid not in (ppid(pid), ppid(ppid(pid))):
            print("broker: refused peer", pid, file=sys.stderr); c.close(); continue
        kind, _, prompt = req.partition("\n")
        if kind == "known":
            ans = known
        elif prompt.rstrip().endswith("Password:") or prompt.endswith("'s password: "):
            ans = password
        elif "Verification code" in prompt:
            ans = totp(totp_secret)
        else:
            print("broker: unknown prompt refused:", repr(prompt), file=sys.stderr); ans = None
        print("broker: answered", kind, repr(prompt) if kind == "ask" else "", file=sys.stderr)
        c.sendall(b"" if ans is None else ans.encode()); c.close()

threading.Thread(target=serve, daemon=True).start()
sock_dir = os.path.expanduser("~/.ssh/sockets"); os.makedirs(sock_dir, mode=0o700, exist_ok=True)
helper = os.path.abspath("askpass.py")
env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_AUTH_SOCK")}
env.update(SSH_ASKPASS=helper, SSH_ASKPASS_REQUIRE="force", SSHABLE_BROKER=path)
master = subprocess.Popen(["ssh", "-F", "/dev/null", "-N", "-M",
    "-o", "ControlPath=~/.ssh/sockets/%C", "-o", "ControlPersist=no",
    "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", f"KnownHostsCommand={helper} --known %H %p", "-o", "StrictHostKeyChecking=yes",
    "-o", "PreferredAuthentications=keyboard-interactive,password",
    "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
    "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
    "-p", port, "-l", user, host], env=env, stdin=subprocess.DEVNULL, start_new_session=True)
print("broker: master pid", master.pid, file=sys.stderr)
master.wait(); print("broker: master exited", master.returncode, file=sys.stderr)
```

`askpass.py`:

```python
#!/usr/bin/env python3
"""Askpass and KnownHostsCommand helper: forwards the prompt to the broker."""
import os, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(os.environ["SSHABLE_BROKER"])
s.sendall(("known\n" + " ".join(sys.argv[2:])) .encode() if sys.argv[1:2] == ["--known"] else ("ask\n" + (sys.argv[1] if len(sys.argv) > 1 else "")).encode())
s.shutdown(socket.SHUT_WR)
data = b"".join(iter(lambda: s.recv(4096), b""))
if not data and sys.argv[1:2] != ["--known"]: sys.exit(1)
sys.stdout.write(data.decode() + ("" if sys.argv[1:2] == ["--known"] else "\n"))
```
