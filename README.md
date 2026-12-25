<!-- markdownlint-disable MD033 MD041 -->

<div align="center">

<img src="docs/brand/logo/svg/sshable-icon.svg" width="88" height="88" alt="" />

# SSHable

[![Code quality](https://github.com/host39/sshable/actions/workflows/code-quality.yml/badge.svg)](https://github.com/host39/sshable/actions/workflows/code-quality.yml)
[![License](https://img.shields.io/github/license/host39/sshable)](LICENSE)

</div>

SSHable is a small local app that remembers how to sign in to every machine in a homelab and keeps an SSH connection open for each host you switch on, so `ssh` in the terminal goes through without a password, code or key. All credentials live in one strongly encrypted file on your own computer that you can copy to another machine. There is no server. It runs on Linux and macOS.

- [Idea](docs/product/idea.md)
- [Requirements](docs/product/requirements.md)
- [Requirement coverage](docs/product/coverage.md)
- [Control path and terminal setup](docs/control-path.md)
- [Hosts and keys](docs/hosts.md)
- [Connections and reconnecting](docs/connections.md)
- [Moving the store](docs/moving-the-store.md)
- [Locking](docs/locking.md)
- [Security keys](docs/security-keys.md)
- [Working on SSHable](docs/dev.md)
- The roadmap is the [GitHub issues](https://github.com/host39/sshable/issues).

## Install

Each [GitHub release](https://github.com/host39/sshable/releases) carries a `.deb` and an AppImage for x86-64 Linux, built by GitHub Actions and not signed. A disk image for macOS follows with a later release. `SHA256SUMS.txt` lists their checksums.

### Linux

```sh
sudo apt install ./SSHable_*_amd64.deb   # Debian, Ubuntu 22.04 and newer
chmod +x SSHable_*.AppImage && ./SSHable_*.AppImage
```

| Needs | Why |
| --- | --- |
| OpenSSH client 8.5 or newer | SSHable runs the system `ssh` as the control master and answers host keys through `KnownHostsCommand` (8.5). The `.deb` depends on it; with the AppImage, install `openssh-client` yourself |
| WebKitGTK 4.1 | The window. The `.deb` pulls it in; the AppImage carries it |
| logind and a desktop session | Locking before sleep, on screen lock and after idle ([locking](docs/locking.md)). Without them the store locks only by hand |
| AppIndicator library | The tray icon (`libayatana-appindicator3-1`). The `.deb` depends on it; the AppImage carries it |
| Tray support on GNOME | GNOME shows tray icons only with the AppIndicator extension (`gnome-shell-extension-appindicator`). Without it, closing the window keeps SSHable running and starting SSHable again shows the window |
| A udev rule for security keys | Unlocking and signing in with a FIDO2 key ([security keys](docs/security-keys.md)). systemd and `libfido2-1` ship it |

Start at Login is off by default. Turning it on writes an XDG autostart entry (`~/.config/autostart/SSHable.desktop`) that starts SSHable with its window hidden.

### macOS

macOS 13.3 or newer, on Apple silicon or Intel, once a release carries the disk image. Open the `.dmg` and drag SSHable to Applications. The app has no Apple developer signature, so macOS stops the first start: open System Settings, Privacy & Security, and choose Open Anyway next to SSHable, or allow it in a terminal:

```sh
xattr -d com.apple.quarantine /Applications/SSHable.app
```

SSHable then sits in the menu bar, with no Dock icon. It uses the `ssh` that comes with macOS. Start at Login, off by default, writes a launch agent (`~/Library/LaunchAgents/SSHable.plist`).

## License

[MIT](LICENSE)

The SSHable™ name and logo are trademarks of this project and are not covered by the license. See [TRADEMARKS.md](TRADEMARKS.md) before using them anywhere else.
