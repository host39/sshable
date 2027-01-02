# Hosts

A host is everything SSHable needs to sign in to one machine (#16). Hosts and keys live only in the encrypted store ([ADR-002](adr/002-encrypted-store.md)); `packages/native/src/store/host.rs` and `key.rs` hold the code.

## Host Fields

| Field | Required | Accepted |
| --- | --- | --- |
| Name | Yes | Up to 64 characters, unique among hosts |
| Address | Yes | A host name, an IPv4 address or an IPv6 address without brackets; never starts with `-` |
| Port | Yes | 1 to 65535; the form defaults to 22 |
| User | Yes | No spaces; never starts with `-` |
| Password | No | Any non-empty text |
| TOTP secret | No | A base32 secret (spaces, dashes, padding and lower case allowed; at least 80 bits) with SHA-1, 6 digits and 30 seconds, or an `otpauth://totp/` URI with its own `algorithm` (SHA1, SHA256, SHA512), `digits` (6 to 8) and `period` (1 to 300) |
| Key | No | One stored key, picked by id |
| Passkey | No | One stored security key, asked on top of the rest ([security keys](security-keys.md#a-passkey-on-top-of-other-sign-in)) |
| Quick secrets | No | Named secrets copied by shortcut ([quick secrets](quick-secrets.md)), names unique per host |
| Host keys | No | The pinned OpenSSH host keys (trust on first use) |

Every credential is optional and any combination works, since servers ask for different factors. An edit sends each secret as keep, clear or set, so the form never needs a secret back to save the others. Lists get a summary that says which secrets are set and never carries a value.

## Keys

Keys are stored once and picked by hosts, so one key serves several hosts. A key in use cannot be removed.

| Kind | Stored | Added by |
| --- | --- | --- |
| OpenSSH key | The private key file as imported, and its passphrase when it has one | Importing a file: an encrypted key must open with the given passphrase; DSA is refused |
| Generated key | A new Ed25519 key | **Generate**: the list shows its public key to copy into the server's `authorized_keys` |
| FIDO2 security key (`sk-*`) | The handle file; the private key stays on the device | Importing the `id_*_sk` file. SSHable signs on the device and can read resident keys from it ([security keys](security-keys.md)) |
| PIV or PKCS#11 token | The provider library path, the token key's public key and, optionally, its PIN | The form. Confirm with the store password or an enrolled store security key. OpenSSH loads the provider library, so choose one you trust |

## Test Connection

`scan` runs `ssh-keyscan` against the address and port and returns each offered host key with its SHA-256 fingerprint. Compare the offered fingerprints with the server. Add verified keys to the trusted set, or choose **Replace Trusted Keys** to keep only the selected keys. The draft is saved when you choose **Save**. Test Connection signs in once with the form's credentials and closes the connection without saving ([connections](connections.md)). If you add a trusted key to an existing host and keep stored sign-in credentials, Test Connection and Save require the store password or a fresh verification with an enrolled store security key. Each security key verification applies to one operation on that host and key set.
