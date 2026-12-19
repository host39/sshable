# SSHable

SSHable is a small local app that remembers how to sign in to every machine in a homelab and keeps an SSH connection open for each host you switch on, so `ssh` in the terminal goes through without a password, code or key. All credentials live in one strongly encrypted file on your own computer that you can copy to another machine. There is no server. Linux comes first, then macOS.

- [Idea](docs/product/idea.md)
- [Requirements](docs/product/requirements.md)
- [Requirement coverage](docs/product/coverage.md)
- [Control path and terminal setup](docs/control-path.md)
- [Hosts and keys](docs/hosts.md)
- [Connections and reconnecting](docs/connections.md)
- [Moving the store](docs/moving-the-store.md)
- [Locking](docs/locking.md)
- [Working on SSHable](docs/dev.md)
- The roadmap is the [GitHub issues](https://github.com/host39/sshable/issues).

## License

[MIT](LICENSE)
