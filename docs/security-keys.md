# Security Keys

A FIDO2 security key can unlock the store beside the password (#15, [ADR-002](adr/002-encrypted-store.md), [ADR-003](adr/003-security-key-client.md)). `packages/native/src/fido/` talks to the key; `packages/native/src/store/` keeps its slot.

**Not tried on a physical key yet.** The tests use a software key that an independent client (python-fido2) accepts.

## Use

| Action | Where | Touches |
| --- | --- | --- |
| Unlock | Unlock with Security Key, on the locked screen | 1 |
| Add | Settings, Security Keys: a name, then the key | 3: create the credential, read its secret, prove that it opens the slot |
| Remove | Settings, Security Keys, asked twice | 0 |
| Remove the password | Settings, once two keys are added | 0 |

- The key needs a PIN or a built-in fingerprint reader, because every unlock verifies the person. SSHable asks for the PIN only when the key wants it, and never stores it.
- The key must support `hmac-secret`. Adding one that does not fails with that reason.
- Up to 10 keys. The last way in cannot be removed, and the password only goes while two keys stay.
- A copy of the store made before a key was removed still opens with that key.

## Setup on Linux

The key must be a USB key, and the desktop user needs access to it. Distributions ship the udev rule with systemd or `libfido2-1`; SSHable says so when a key is present but cannot be opened. Bluetooth, NFC and phone passkeys are not supported.

## How It Works

1. SSHable lists the FIDO devices and asks each silently whether it holds one of the store's credentials, so only the right key blinks. Keys that demand verification for every request come last.
2. The key's `hmac-secret` output for the slot's salt unwraps the store's data key (RSAuth's vault). It never leaves the Rust process.
3. One request runs at a time. It ends after 60 seconds without an answer, on Cancel, and when the store locks or another store opens.

## Tests

| Test | Covers |
| --- | --- |
| `cargo test -p sshable-native` | The client against the software key (both PIN protocols, wrong PIN, cancel, several keys), and the store and app on top |
| `python3 scripts/tests/software-key.py` | The software key itself, driven by python-fido2 (`pip install fido2==2.3.0`) |
