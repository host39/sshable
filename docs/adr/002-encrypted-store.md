# ADR-002: One Encrypted Store File on RSAuth's Vault, Kept Offline

## Status

Accepted. [ADR-004](./004-macos.md) adds the macOS folders, lock triggers and hardening.

## Context

Everything SSHable knows lives in one encrypted file: hosts, addresses, users, passwords, TOTP secrets, private keys and their passphrases, hardware key handles, pinned host keys and quick secrets (#26). The person can copy that file to another machine and open it there (#20). Nothing is stored in plaintext, and the store opens only with the store password (#14) or a hardware passkey (#15). The owner asked for the highest practical standard of encryption and for no recovery backdoor, and first decided in #14 against a recovery key, since several hardware keys cover a lost one. An optional one, made only when the person asks, was allowed later.

RSAuth's client vault (`rsauth::vault`, [RSAuth ADR-007](https://github.com/atb00ker/rsauth/blob/main/docs/adr/007-e2ee-vault.md), [ADR-012](https://github.com/atb00ker/rsauth/blob/main/docs/adr/012-vault-security-keys.md), [ADR-018](https://github.com/atb00ker/rsauth/blob/main/docs/adr/018-crypto-baseline.md)) already solves the hard parts: a random data key, slots that each wrap it, a seal over the slot list, and record encryption. It is pure Rust on RustCrypto with no IO and randomness passed in. It was built for a server that stores the header; SSHable has none.

Facts checked on 2026-12-19 against `atb00ker/rsauth` on its default branch (`crates/rsauth-vault`, the facade's `vault` and `vault-os` features) and its open issues.

## Decision

### Reuse the RSAuth Vault Offline

SSHable takes the vault through the `rsauth` facade (a git dependency pinned to a commit, `default-features = false`, feature `vault-os`) and writes no cryptography of its own. The facade without default features brings no HTTP, database or async runtime crate, which keeps `pnpm boundaries` and the local-only rule intact.

What the server did, the file and SSHable do now:

| Server part in RSAuth | Offline in SSHable |
| --- | --- |
| Stores the header (`kid`, `epoch`, `verifier`, `seal`, slots) | The store file holds it |
| Raises `epoch` on each change and refuses stale writers | SSHable writes the header that `Changes::finish` returns (epoch plus one); one writer at a time through a file lock |
| Checks `proof` against `verifier` | Not needed: no one else to convince. `verifier` stays in the header because the seal covers it, and SSHable never computes a `proof` |
| Remembers disabled vaults' epochs | Not needed: a new store is a new file with a new store id |
| Client memory of the highest epoch (rollback check) | SSHable keeps it per store id in `$XDG_STATE_HOME/sshable/seen.json` (store and key IDs and epochs) and unlocks with `seen` |

RSAuth returns the next header from both `Changes::finish` and `Keys::rotate` ([atb00ker/rsauth#118](https://github.com/atb00ker/rsauth/issues/118)), so SSHable stores it and never applies the epoch rule by hand.

### Unlock Slots

| Way in | Vault slot | Secret | Limits |
| --- | --- | --- | --- |
| Store password | `passphrase` | Argon2id output, then HKDF-SHA256 (RSAuth's derivation) | Exactly one; at least 12 characters (RSAuth's rule) |
| Hardware passkey (FIDO2) | `security_key` | The key's `hmac-secret` output on the slot's own 32-byte salt, user verification (PIN or built-in) required | Up to 10, one per key |
| Recovery key | `recovery_key` | 32 random bytes and a checksum in RSAuth's Crockford base32, written on paper | At most one, off by default. Using it sets a new password. It never counts as the last way in |

- **Creation** asks for the password, so every store starts with a way in that needs no device. Keys are added after. The password slot can be removed only while at least two keys remain, and the last way in is never removable (RSAuth refuses an empty slot set; SSHable adds the two-key rule).
- **Hardware keys on Linux** talk CTAP2 over USB through an implementation of RSAuth's `prf::native::Authenticator` trait, using RSAuth's `enroll` (wrap, then a fresh touch that must open the slot before it is saved) and `unlock`. That implementation is SSHable's own small CTAP2 client, shared with the agent's FIDO2 signing ([ADR-003](./003-security-key-client.md)). Phone passkeys over the hybrid transport are out of scope.
- **Relying party id:** every security key slot uses the fixed RP id `sshable.localhost`. It passes RSAuth's check, no one can register it as a public domain, and a fixed value means a key enrolled on one machine opens the store on any other. Websites cannot ask for these credentials; only a page served on the person's own loopback under that name could, which already needs code running as the person.
- **Slot labels are generic** (`password`, `key-1`, `key-2`) because labels sit in the plaintext header. The names the person gives their keys live in the encrypted body, keyed by slot id.

### Primitives and Parameters

All from RustCrypto through `rsauth-vault`; SSHable chooses only the Argon2id cost and the file layout.

| Purpose | Primitive | Parameters |
| --- | --- | --- |
| Data key | 32 random bytes from the OS (`getrandom`) | One per store; a new one only on rotation |
| Password to key | Argon2id, then HKDF-SHA256 | m = 128 MiB (RSAuth's upper bound), p = 1, t calibrated at creation to about one second on that machine, never below 5 or above 16; 16-byte random salt |
| Hardware key to key | FIDO2 `hmac-secret` (32 bytes), then HKDF-SHA256 salted with the slot's salt | User verification required |
| Wrap of the data key | XChaCha20-Poly1305, random 24-byte nonce | Associated data binds kid, slot id, kind and KDF inputs (RSAuth) |
| Seal of the header | HMAC-SHA256 under a key derived from the data key | Covers kid, epoch, verifier and every slot (RSAuth) |
| Store body | XChaCha20-Poly1305 under the data key (`Keys::encrypt`) | Label `sshable/store/body/v1`; fields: format id, store id, kid, epoch |

- Argon2id parameters live in the password slot (RSAuth's `kdf`: m, t, p, salt) and are sealed, so any machine derives the same key from them. A machine that unlocks in under half a second rewraps the password slot with a higher t and a fresh salt at that unlock, up to 16; SSHable never lowers t on its own, so a slower machine waits longer instead of weakening the store.
- Binding the epoch into the body's associated data ties the body to its header: an old body cannot be paired with a newer header or the other way round.

### File Layout

One JSON document with unknown fields refused:

```json
{
  "format": "sshable/store/v1",
  "store": "<16 random bytes, base64url>",
  "vault": { "scheme": "rsauth/v1", "kid": "...", "epoch": 7, "verifier": "...", "seal": "...", "slots": [] },
  "body": "<base64url of the sealed body>"
}
```

- `vault` is RSAuth's `Header` exactly as the library serializes it.
- The body is the whole host list as **one sealed record**, never one record per host: SSHable reads and writes the whole store anyway, and a single record hides how many hosts exist and which changed. The plaintext is a JSON document (hosts with their credentials, quick secrets, pinned host keys, the names of the hardware keys) followed by zero padding to the next power of two, at least 64 KiB, so the file size gives only a coarse size class. The fields of a host are #16's to define.
- Readable without unlocking: the format id, the store id, the key id, the epoch (how many changes were saved), the number and kinds of slots, the Argon2id cost, each key slot's salt, credential id and RP id, and the size class. Nothing names a host, address, user or key.
- Per-machine settings (the control path pattern of #12, shortcuts, the idle timeout) live in a plain settings file under `$XDG_CONFIG_HOME/sshable/` and never in the store, so they do not travel and do not need unlocking. They hold no host data.

### Changes, Password Changes and Rotation

- Adding a key, removing a key, renaming one and changing the password replace slots through `Changes` (epoch plus one, new seal) and rewrite the file. Adding a key and making a recovery key ask for the store password again, when the store has one. The body is re-encrypted with a fresh nonce on every save.
- A password change rewraps only the password slot, as #14 asks, so it needs no key touches. An older copy of the file still opens with the old password and shows the data as it was then; SSHable replaces its own backup copy in the same save (below) and says that copies made elsewhere keep the old password.
- **Rotate store key** is an explicit action (password plus a touch of each remaining key): a new data key and key id, every slot rewrapped, the body re-encrypted. The file changes once, after the last touch. A recovery key cannot be rewrapped without typing it, so the person gets a new one. SSHable suggests it after removing a lost key or when the person says a password leaked. Afterwards no old copy opens anything written later.

### Writes Never Break the File

- The store file is `0600` in a `0700` directory; the default path is `$XDG_DATA_HOME/sshable/store.sshable`, and Open Store (#20) can point at another.
- SSHable takes an exclusive `flock` on `store.sshable.lock` beside the store while it is open, so a second instance or another user of a shared folder cannot interleave writes. The lock sits on its own file because every save renames a new file over the store.
- Each save writes a new file beside the store (`O_EXCL`, `0600`), `fsync`s it, keeps the current file as `store.sshable.previous` and renames the new file over the store, then `fsync`s the directory. A crash leaves either the old or the new file, never a half-written one.
- When the store does not parse or authenticate, SSHable offers the previous copy and says which epoch it holds. Saves that change slots overwrite the previous copy with the new file as well, so a removed key or an old password does not survive there.

### Rollback and Copies

- A machine that has seen epoch N of a store refuses a file of that store with a lower epoch (`VaultError::Rollback`) and shows that the file is older than the one last opened here, with a deliberate **Open Anyway** that updates history only after the credential succeeds. A first open on a new machine cannot detect a rollback (trust on first use, as RSAuth says).
- This machine also remembers the last authenticated store key ID. A different key ID requires **Open Anyway** even if the file has a newer epoch. A rotation performed elsewhere gives the same warning. Accept it only if you trust that copy. A recovery or rotation on this machine updates the key ID and epoch together. Rotation saves the new history before it replaces the store file. If the history cannot be written, SSHable leaves the existing key in place.
- If `seen.json` cannot be read and SSHable has no epoch in memory, the window asks for **Open Anyway**. After a successful unlock, invalid contents are preserved beside `seen.json` and history is rebuilt. If a history write fails, the store stays open, reports the failure, and retains the accepted epoch in memory until quit.
- There is no sync. Two machines editing copies of one store make two diverging files with the same store id; SSHable does not merge them before 1.0.0 and warns on export that the copy is separate from then on (#20).

### Memory and Locking

- Decrypted data sits only in zeroizing types in the Rust core (RSAuth's `Zeroizing` outputs, `zeroize` on SSHable's own types) and is wiped when the store locks. The web view never receives a secret (ADR-001).
- At start, before the store opens, SSHable marks itself non-dumpable (`PR_SET_DUMPABLE` 0), which stops core dumps and ptrace by other processes of the same user, and sets its core size limit to zero. Pages holding the data key and the decrypted body are locked against swapping where `RLIMIT_MEMLOCK` allows (commonly 8 MiB, enough for a store) and excluded from dumps. Unsafe code stays out of SSHable's crates (`unsafe_code = "forbid"`), so this goes through `region`, whose `lock` returns a guard that unlocks on drop (#32, [locking](../locking.md)). Dumps are already off for the whole process, so no `MADV_DONTDUMP` is needed. The Argon2id working memory (128 MiB) cannot be locked; the argon2 crate wipes it when done.
- Hibernation writes all memory to disk, so the store locks before suspend and hibernate (logind `PrepareForSleep`). It also locks when the screen locks and after 15 minutes of session idle where the desktop reports idleness; the timeout is a per-machine setting. #32 builds these triggers on logind and the desktop's D-Bus interfaces through `zbus` ([locking](../locking.md)). What enabled connections do while locked is the `whileLocked` setting (#14): by default live sockets stay up, nothing new connects and a dropped connection waits for the unlock; `closeAll` closes every socket on lock. The owner chose the default in #14 because the person may be using the connections. Both settings cancel in-progress sign-ins and Test Connection. The app waits up to two seconds for those operations to release their secrets before it returns from locking. A blocked hardware or OS call can outlast that wait.

### Format Versioning

`format` names the file layout (`sshable/store/v1`) and `vault.scheme` the vault's cryptography (`rsauth/v1`). SSHable refuses any other value before reading further. Before 1.0.0 there is no migration code: a format change means a new store (the project instructions; DotMCP compatibility). From 1.0.0 a later format comes beside this one.

### Threat Model

| Attacker | Protected | Not protected |
| --- | --- | --- |
| Has a copy of the file (backup, lost USB stick, cloud folder) | Every host, credential and name; offline guessing pays Argon2id at 128 MiB per guess against a password of at least 12 characters; key slots need the key and its PIN | The metadata listed under File Layout; a weak password chosen by the person; old copies keep the password and keys they had until a rotation |
| Can change the file but not read it | Edited slots fail the seal, an edited body fails authentication, a swapped older file fails the rollback check on machines that saw a newer one | Deleting or corrupting the file (the previous copy and the person's backups help); a rollback on a machine that never saw the newer epoch |
| Has a hardware key but not its PIN | Nothing opens: user verification is required | A key without a PIN set: the person is told to set one when adding it |
| Has an old store copy and its key, and can replace the store file | A computer that has seen the rotation warns about a different key ID even when the incoming epoch is higher | Old copies remain readable with their own keys. A first open on another computer has no stored key history |
| Has the laptop while the store is unlocked | Locking on idle, screen lock and suspend wipes the secrets; a new security key, recovery key or password needs the current password or a fresh touch on an existing key when there is no password, so an exported copy does not open for them | Before it locks: every enabled host is reachable through its socket and quick secrets can be picked. |
| Changes a host's trusted keys from the unlocked window | Test Connection and Save require the store password before credentials are reused with an added host key | A store with no password requires the host credentials to be entered again or replaced. Adding a new way to unlock this store requires an existing security key |
| Malware running as the person | Core dumps and same-user ptrace are blocked; the helper sockets check their peer (ADR-001) | It can use any control socket, read the clipboard, log keystrokes including the password, or replace the SSHable binary. SSHable cannot defend against code running as the person and does not claim to |
| Root, the kernel, physical memory access | Nothing | Out of scope, as is full-disk encryption, which is the person's job |

## Consequences

### Positive

- No homemade cryptography: SSHable uses RSAuth's audited-crate formats and its test vectors, and improvements to the vault reach SSHable.
- The same hardware key and password open the store on any machine; nothing machine-specific is inside.
- A copy of the file names no host, user or key, and its size reveals only a coarse class.
- Atomic file replacement reduces the risk of a partial write. A valid previous copy can recover a damaged primary.

### Negative

- Hardware key unlock is tested against a software key only until someone tries a real one (ADR-003).
- Changing the password leaves older copies openable with the old password until the person rotates or deletes them.
- The Argon2id memory is capped at RSAuth's 128 MiB bound, and unlocking takes about a second by design.
- Rollback is only caught on machines that saw the newer file.

### Neutral

- `verifier` is stored though no one checks it, because the seal covers it.
- The whole store is rewritten on each save, which is cheap at homelab sizes (tens of hosts).

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| age (`rage`) with a passphrase or `age-plugin-fido2-hmac` | scrypt instead of Argon2id, a plugin process for hardware keys, and no seal over the set of recipients; a second format beside RSAuth's for the same job |
| SQLCipher or another encrypted database | A database and native library for one small document; per-page encryption leaks more structure than one sealed body |
| One sealed record per host with a plaintext index | Leaks the host count and which host changed; saves nothing because the whole file is rewritten anyway |
| The desktop keyring (Secret Service) for the data key | Not portable across machines, unlocks with the login session instead of the store password, and any app of the person can read it |
| Argon2id above 128 MiB | RSAuth refuses parameters outside its bounds so a hostile header cannot hang a client; 128 MiB with five or more passes is already above OWASP's and RFC 9106's second recommendation |
| Rotating the data key on every password change | Needs a touch of every hardware key for a routine change; offered as an explicit action instead |
| A password-less store with only hardware keys from the start | Losing the only key locks the person out at once; keys are added after the password, and the password can go once two keys exist |

## References

- [ADR-001](./001-connection-engine.md), [requirements](../product/requirements.md)
- Issues #14 (password unlock; lock behavior decided), #32 (lock triggers, memory locking), #15 (hardware passkey unlock), #16 (host fields), #20 (portable store), #22 (security review), #26 (quick secrets)
- RSAuth [ADR-007](https://github.com/atb00ker/rsauth/blob/main/docs/adr/007-e2ee-vault.md), [ADR-012](https://github.com/atb00ker/rsauth/blob/main/docs/adr/012-vault-security-keys.md), [ADR-018](https://github.com/atb00ker/rsauth/blob/main/docs/adr/018-crypto-baseline.md); issues [#55](https://github.com/atb00ker/rsauth/issues/55) and [#118](https://github.com/atb00ker/rsauth/issues/118)
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) (Argon2), [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
