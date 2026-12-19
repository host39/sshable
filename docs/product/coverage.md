# Requirement Coverage

Maps each requirement in [requirements.md](./requirements.md) to the issue that delivers it or a decision. Nothing is implemented yet; the repository holds documentation only. Update this table when an issue closes or a requirement changes.

| Requirement | Covered by |
| --- | --- |
| Small list window, not a full-screen app | #4 |
| No server, account, sync or telemetry | Decision; enforced in #4 |
| Linux first | #4 to #8 |
| macOS after Linux | #9 |
| Add, edit and delete hosts with every credential | #5 |
| Store design: one encrypted file, algorithms, unlock slots | #2 |
| Unlock only by password or hardware passkey, no backdoor | #2 (design), #6 |
| Enabled host keeps a socket alive and reconnects on drop | #3 (design), #7 |
| Disabled host removes its socket | #7 |
| `ssh` through the socket with no prompt | #3 (socket format waits on the owner's example), #7 |
| Everything encrypted, secrets only in memory while unlocked | #2, #6 |
| Copy the store file to another machine | #2 (format), #8 |
| SSH keys stay out of Headquarter | Decision in Headquarter ADR-009 |
