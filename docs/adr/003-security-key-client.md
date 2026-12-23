# ADR-003: A Small CTAP2 Client in SSHable

## Status

Accepted. Changes two points of earlier decisions: [ADR-001](./001-connection-engine.md) named libfido2, and [ADR-002](./002-encrypted-store.md) expected the hardware client in RSAuth.

## Context

SSHable needs a FIDO2 security key for two jobs: unlocking the store with `hmac-secret` (#15) and signing for OpenSSH `sk-*` keys in its agent (#35). RSAuth has the vault side (`enroll`, `unlock` and the `Authenticator` trait) and leaves the device to the application until [atb00ker/rsauth#55](https://github.com/atb00ker/rsauth/issues/55), which is blocked on hardware. Waiting would block SSHable on an issue that only covers the first job.

The client has to keep the PIN out of logs and wipe it, let the person cancel a waiting touch, try several connected keys, and run in tests without a device. SSHable's crates forbid unsafe code.

Facts checked on 2026-12-21.

## Decision

SSHable has its own CTAP2 client in `packages/native/src/fido/`, limited to what the two jobs need. It writes no cryptographic primitive: ECDH, AES-CBC, HMAC and HKDF come from RustCrypto, and CBOR from `ciborium`.

| Part | Decision |
| --- | --- |
| Transport | USB HID through Linux `hidraw`, found in sysfs by the FIDO usage page. No C library; the person needs only the udev rule their distribution ships |
| Commands | `getInfo`, `clientPIN` (protocols one and two, PIN and built-in verification tokens), `makeCredential`, `getAssertion` with `hmac-secret`, `credentialManagement` to list resident SSH keys |
| Boundary | A `Finder` lists devices and a `Reports` device moves 64-byte reports. Everything above runs the same on hardware and in tests |
| Tests | A software security key behind the same boundary, itself checked with python-fido2 as an independent client (`scripts/tests/software-key.py`); its SSH signatures are checked by a real `sshd` |
| RSAuth | `StoreKey` implements RSAuth's `Authenticator`, so the vault format and the order of wrapping and proving stay RSAuth's |

When RSAuth ships its own client, SSHable can swap `StoreKey` without a store format change.

## Consequences

### Positive

- Unlocking and signing share one client, and a touch can be cancelled from the window.
- No native library to build, ship or audit, and the PIN stays in zeroizing buffers.

### Negative

- SSHable maintains a protocol client. A software key and python-fido2 agree with it, but **no physical key has been tried yet**: quirks of real firmware are unknown.
- macOS needs its own transport ([ADR-004](./004-macos.md)).

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Bindings to libfido2 | A C library to ship, unsafe code at the boundary, and no way to put a software key under it in tests |
| `ctap-hid-fido2` | Prints to the terminal, no transport to replace in tests, builds the C hidapi, and does not wipe the PIN |
| Mozilla `authenticator` | Links libudev and depends on the unmaintained `serde_cbor` |
| `soft-fido2` | Too new to rely on |
| Waiting for rsauth#55 | Blocked on hardware, and does not cover agent signing |

## References

- [Security keys](../security-keys.md)
- [CTAP 2.1](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html)
- Issues #15, #35
