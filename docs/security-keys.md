# Security Keys

A FIDO2 security key can unlock the store beside the password (#15, [ADR-002](adr/002-encrypted-store.md)) and sign in to hosts with an OpenSSH `sk-*` key (#35, [ADR-001](adr/001-connection-engine.md)). Both use SSHable's own client ([ADR-003](adr/003-security-key-client.md)). `packages/native/src/fido/` talks to the key; `packages/native/src/store/` keeps its slot.

**Not tried on a physical key yet.** The tests use a software key that an independent client (python-fido2) accepts, and whose SSH signatures OpenSSH's `sshd` accepts.

## Unlock the Store

| Action | Where | Touches |
| --- | --- | --- |
| Unlock | Unlock with Security Key, on the locked screen | 1 |
| Add | Settings, Security Keys: a name and the store password, then the key | 3: create the credential, read its secret, prove that it opens the slot |
| Remove | Settings, Security Keys, asked twice | 0 |
| Rotate the store key | Settings, Rotate Store Key: the password, then each key in turn | 1 for each key |
| Remove the password | Settings, once two keys are added | 0 |

- The key needs a PIN or a built-in fingerprint reader, because every unlock verifies the person. SSHable asks for the PIN only when the key wants it, and never stores it.
- The key must support `hmac-secret`. Adding one that does not fails with that reason.
- Up to 10 keys. The last way in cannot be removed, and the password only goes while two keys stay.
- A copy of the store made before a key was removed still opens with that key, and gives away the data key. After losing a key, remove it and use Rotate Store Key, so that nothing saved later opens with it.

SSHable remembers the accepted store key after a rotation. It asks before opening a file with a different key, even when the file has a newer epoch. If you rotated on another computer, choose **Open Anyway** only after checking that you have the expected copy.

If SSHable asks which connected key to use, select it before entering a PIN or touching it. If that device disconnects, select a connected key again.

For a passwordless store, touch an existing store security key before adding a password, making a recovery key, or enrolling another security key. Confirm each change separately.

## Sign In to Hosts

A host whose key is an `sk-ssh-ed25519` or `sk-ecdsa-sha2-nistp256` key signs in on the device.

### A Passkey on Top of Other Sign-In

A server can ask for a security key in addition to a password, code or another key. Pick the `sk-*` key under **Passkey** in the host form, and put its public key in `authorized_keys` next to any other. Such a server sets for example:

```text
AuthenticationMethods publickey,publickey
AuthenticationMethods keyboard-interactive,publickey
```

SSHable offers the host's **Key** first, so a server that asks for nothing more never asks for a touch. The touch, PIN and reconnect rules below apply to the passkey too. A phone or cloud passkey cannot sign in over SSH here: the key must be a USB security key.

### Signing In With the Key

| Step | What happens |
| --- | --- |
| Add the key | Keys, Import File for the `id_*_sk` file, or Security Key to read the resident keys (`ssh-keygen -O resident`) off the connected device |
| Turn the host on | Its row says Touch Your Key and the window asks for the touch. A key made with `-O verify-required` asks for its PIN first. From the tray or after a dropped connection, the window comes up by itself |
| Several hosts | One after the other: the next host's `ssh` starts only when the one before is done |
| No touch | The sign-in stops with the reason and waits for Retry. It never blinks again on its own for someone who is away |

- Each sign-in takes a touch, reconnects included. Terminals that use the open connection take none.
- The PIN is asked each time and not kept. The handle stays in the store and in memory: never in a file, a process argument, an environment or a log.
- Listing resident keys needs CTAP 2.1 or its preview, and the PIN.
- Old U2F-only keys are not supported.

## Setup on Linux

The key must be a USB key, and the desktop user needs access to it. Distributions ship the udev rule with systemd or `libfido2-1`; SSHable says so when a key is present but cannot be opened. Bluetooth, NFC and phone passkeys are not supported.

## Setup on macOS

None: macOS lets apps use USB security keys without a permission. Touch ID and passkeys in iCloud cannot be used, since Apple gives those only to apps from a developer account ([ADR-004](adr/004-macos.md)).

## How It Works

1. SSHable lists the FIDO devices and asks each silently whether it holds one of the store's credentials, so only the right key blinks. Keys that demand verification for every request come last. When SSHable cannot determine which device holds the credential, it asks you to select a key before using the PIN.
2. The key's `hmac-secret` output for the slot's salt unwraps the store's data key (RSAuth's vault). It never leaves the Rust process.
3. One request runs at a time. It ends after 60 seconds without an answer, on Cancel, and when the store locks or another store opens.

Locking the store cancels a pending SSH touch or PIN request, including when using Test Connection. SSHable waits up to two seconds for sign-in cleanup.

## Tests

| Test | Covers |
| --- | --- |
| `cargo test -p sshable-native` | The client against the software key (both PIN protocols, wrong PIN, cancel, several keys), and the store and app on top |
| `cargo test -p sshable-dca --test connect -- --ignored` | Sign-in to a real `sshd` with a touch, with a PIN, cancelled, and without the key ([live tests](connections.md#live-tests)) |
| `python3 scripts/tests/software-key.py` | The software key itself, driven by python-fido2 (`pip install fido2==2.3.0`) |
