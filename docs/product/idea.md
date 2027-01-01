# Idea

A homelab has many machines, and remembering how to SSH into each one, with its address, user, password, one-time code and key, is tedious. SSHable keeps all of that in one strongly encrypted file on the person's own computer and holds an SSH connection open for every host they switch on, so a plain `ssh` in the terminal goes straight through without asking for anything. It is a small local tool with no server, a short list rather than a full-screen app.

Linux is the first desktop platform. SSHable uses the system OpenSSH client so terminal connections work with the tools the person already uses. It shows which desktop events can lock the store in the current session. The app is packaged as a Debian package and an AppImage. [Architecture](../ARCHITECTURE.md) · [Requirements](requirements.md)
