# Features

## Scope and Shared Rules

SSHable is an offline vault and connection manager for one desktop OS account on Linux or macOS. It runs a small window and tray/menu bar control. A user records SSH hosts and credentials, enables selected connections and reuses them with the system OpenSSH client. There is no account service, synchronization or telemetry. An encrypted portable store contains host and credential information; ordinary local settings contain machine-specific preferences. Host names, addresses and secret values remain hidden on locked screens.

## Feature Index

| ID | Outcome | Status |
| --- | --- | --- |
| [F-001](#f-001-create-and-unlock-a-private-store) | Create and unlock a private store | Supported |
| [F-002](#f-002-manage-password-and-recovery-access) | Manage password and recovery access | Supported |
| [F-003](#f-003-unlock-and-manage-fido2-security-keys) | Unlock and manage FIDO2 security keys | Supported |
| [F-004](#f-004-rotate-store-encryption-and-recognize-stale-copies) | Rotate store encryption and recognize stale copies | Supported |
| [F-005](#f-005-export-open-and-recover-a-portable-copy) | Export, open and recover a portable copy | Supported |
| [F-006](#f-006-lock-by-request-or-desktop-event) | Lock by request or desktop event | Supported |
| [F-007](#f-007-add-edit-and-remove-a-host) | Add, edit and remove a host | Supported |
| [F-008](#f-008-pin-the-server-key-and-test-safely) | Pin the server key and test safely | Supported |
| [F-009](#f-009-maintain-shared-ssh-credentials) | Maintain shared SSH credentials | Supported |
| [F-010](#f-010-open-and-reuse-an-ssh-master-connection) | Open and reuse an SSH master connection | Supported |
| [F-011](#f-011-configure-safe-control-paths) | Configure safe control paths | Supported |
| [F-012](#f-012-reconnect-enabled-hosts-and-communicate-failures) | Reconnect enabled hosts and communicate failures | Supported |
| [F-013](#f-013-use-a-physical-ssh-security-key-without-sharing-the-secret) | Use a physical SSH security key without sharing the secret | Supported |
| [F-014](#f-014-use-the-tray-window-and-startup-preferences) | Use the tray, window and startup preferences | Supported |
| [F-015](#f-015-copy-a-connected-hosts-named-secret) | Copy a connected host's named secret | Supported |
| [F-016](#f-016-integrate-shortcuts-and-expire-clipboard-safely) | Integrate shortcuts and expire clipboard safely | Supported |

## Store and Unlock

### F-001 Create and unlock a private store

**Supported**. On first launch, create a store with a password of at least 12 characters or open an existing file. One encrypted record contains hosts, credentials, keys, pinned host keys and names of hardware keys. Only metadata such as format, key/slot types and file size class is visible without unlocking. Wrong secrets or damaged authenticated content cannot reveal the body. Native code keeps decrypted values, while the window receives only summaries. Create a store, close it and check the locked state has no host identifiers.

### F-002 Manage password and recovery access

**Supported**. Change or set the password through Settings, with the current password or authorized hardware confirmation when applicable. A store without a password first requires two enrolled security keys; the last usable method cannot be removed. An optional recovery key is off by default, shown once on creation, and recovery sets a new password. There is no provider reset. A password change takes effect for the live store and its maintained previous copy; independently exported older files keep their historical credential. Test the old password against the live store after a password change and expect refusal.

### F-003 Unlock and manage FIDO2 security keys

**Supported** in the application with software-key test evidence. Add up to ten USB FIDO2 keys supporting hmac-secret and verified user presence through PIN or built-in authentication. Enrollment uses the password or an existing key for passwordless authorization and verifies the new slot before saving. Unlock waits for the eligible key, accepts Cancel and does not retain its PIN. Timeout is 60 seconds, and locking or opening another store cancels requests. NFC, Bluetooth, phone passkeys and macOS Touch ID are outside scope. Test a wrong key and then the enrolled key; only the latter opens the vault.

### F-004 Rotate store encryption and recognize stale copies

**Supported**. Explicit rotation uses the authorized password and a touch of each remaining hardware key; if recovery is present, replace its value. Write the new format state only after completing the authorized operation. A store epoch older than this machine last accepted, or different authenticated stored key identity, requires explicit Open Anyway before credential validation. A newly initialized machine has no history from which to detect an older file. Damaged history is preserved and rebuilt after accepted unlock, and an unwritable history can leave an accepted store usable with a warning. A rotation unable to record its new identity preserves the old store key. Test exporting an old copy, rotating and reopening that copy on the same machine to verify the warning.

### F-005 Export, open and recover a portable copy

**Supported**. Export a mode-0600 encrypted snapshot while locked or unlocked; an independent copy has no synchronization and may diverge. Refuse export to the live path, its lock or previous-copy file. Linux and macOS can open the same format using the original password or eligible hardware key. Opening a new store clears previous enabled host selections, and local settings do not travel. The previous valid save is maintained automatically. A conflicting replacement cannot be overwritten by a later save without review; the user can export the open copy. Replacing the external file closes the old file’s masters at the next unlock. Offer the prior saved date and epoch when the primary is damaged; a successful unlock restores that copy and retains the damaged file with its suffix, while a bad credential changes neither. Verify the exported store has pinned host keys but does not inherit local shortcuts or active connections.

### F-006 Lock by request or desktop event

**Supported**. Lock manually, on exposed sleep/screen-lock signals, or after idle time when supported; default 15 minutes, 0 disables idle. Linux Settings reports availability/desktop dependencies and retries signal discovery. With no triggers available, Hosts shows a manual-lock reminder. macOS observes sleep, screen lock, user switching and input idle. Cancel sign-ins, tests, clipboard requests and pending key prompts on lock, allowing up to two seconds for cleanup before locking proceeds. Default Keep Open preserves authenticated masters but starts no new sign-ins until unlock; Close All shuts them down. Unreadable settings show the path of the preserved copy, keep readable settings and fall back to 15 minutes and close-on-lock for damaged lock settings. Lock drops and wipes the key and decrypted body. Memory pinning against swap is best effort within the process limit. Test a connected host and a waiting sign-in under both modes.

## Host Records and Keys

### F-007 Add, edit and remove a host

**Supported**. Use a unique name up to 64 characters, host name or unbracketed IPv4/IPv6 address, user without spaces and port 1–65535 (default 22). Address and user cannot start with a dash. Password, one-time code, saved key, passkey (a security key asked on top) and quick secrets are optional. Open each unused sign-in option only when you need it. TOTP accepts normalized base32 of at least 80 bits (SHA-1, 6 digits, 30 seconds by default) or an otpauth TOTP URI with SHA-1, SHA-256 or SHA-512, 6–8 digits and period 1–300 seconds. Edit each saved secret as keep, replace or clear without revealing it. Removal asks for confirmation and closes this host. Test editing only the port and verify its saved passwords remain set and undisclosed.

### F-008 Pin the server key and test safely

**Supported**. Scan by address and port and compare the offered SHA-256 fingerprints with the server. Keep the existing trusted set and add selected keys, or explicitly replace it with the selected set. A changed or unknown key fails before authentication secrets are offered. Test Connection uses form values in its own temporary socket and closes without saving. Adding trust to an existing record while reusing saved secrets requires the store password or a single-use verification with an enrolled store security key. Test a new untrusted server and ensure wrong key shows its offered fingerprint and creates no usable connection.

### F-009 Maintain shared SSH credentials

**Supported**. Generate Ed25519 with a public key for the remote administrator to enroll, import a compatible OpenSSH private key with the correct passphrase if needed, import an eligible hardware handle or resident key, or add a PKCS#11 provider, public key and optional PIN. Setting PKCS#11 requires store-password or enrolled-key confirmation. Choose a trusted provider library, since the system SSH client executes that library code. DSA is refused. On macOS use RSA for Apple OpenSSH PKCS#11 support. A key can serve multiple hosts and cannot be deleted while referenced. Attempt to delete a referenced key, then remove its references and delete it.

## Connection Management

### F-010 Open and reuse an SSH master connection

**Supported**. Turn a host on and start a system OpenSSH master with its recorded address, port, user, PIN and factor choices. The application tests control readiness for up to 45 seconds, or up to 110 for security-key sign-in. On connected, a separate terminal using the matching pattern and host/user/port can reuse it without factor prompts. Password/OTP prompts are answered once per attempt, matching their recognized type. Unknown, repeated, change-password or host trust prompts fail rather than guessing or reusing credentials. A disabled, failed or cancelled connection has no usable socket. Test a password/OTP host with a terminal and a separate mistyped port.

### F-011 Configure safe control paths

**Supported**. The per-machine default is `~/.ssh/sockets/%C`. Accept an absolute path, a path starting with `~/`, or a filename such as `%h.socket` under the default socket directory. Use a supported connection token and reject resolved paths that collide. Set the same [ControlPath](control-path.md) in the terminal's OpenSSH configuration. The socket directory must be privately writable and owned by the user. Refuse a non-socket occupant instead of removing it, and report expanded paths too long for the OS including OpenSSH's temporary suffix. Linux socket path capacity is 107 bytes, macOS 103 bytes; master startup also needs its extra 17 characters. A terminal using another alias or local hostname hash gets a different socket.

### F-012 Reconnect enabled hosts and communicate failures

**Supported**. Monitor masters once a second. Use OpenSSH keep-alives every 15 seconds with a three-miss limit; after network/address change or wake, probe with a ten-second bound. Retry eligible failures at 2, 4, 8 and 16 seconds, and after five reconnect failures retry every five minutes where permitted. Authentication refusal and changed host key need explicit retry or credential correction. If sign-in ends after an answered secret prompt, at most one automatic reconnect is allowed. Retry or changed credentials reset the affected host’s budget. Unlock probes existing masters and wakes eligible waiting hosts, while disabled ones remain stopped. After TOTP use wait for a new code period before reconnecting. When a locked Keep Open connection drops, report Locked and wait for unlock. Failure labels use local observations rather than remote log text. Test interrupting one server while another remains connected; reconnecting uses its previous socket and the most recently saved credentials.

### F-013 Use a physical SSH security key without sharing the secret

**Supported** with software security-key verification. Import OpenSSH sk-Ed25519 or sk-ECDSA handle or read resident keys with PIN and CTAP 2.1 or its preview, and select it for a host, either as its key or as a passkey asked on top of a password, code or another key (servers with `AuthenticationMethods publickey,publickey` or `keyboard-interactive,publickey`). The window or tray prompts for each master's touch/PIN and serializes such sign-ins. Cancel, no suitable key, timeout or failed verification produces a manual Retry state. Shells which reuse an authenticated master do not ask again. Linux requires USB access permissions and reports when the device exists but cannot be opened. The private key remains on the hardware, and no handles or PINs are placed in command arguments, environment or logs.

### F-014 Use the tray, window and startup preferences

**Supported**. Manage enabled state from a small window or tray; Settings offers Start at Login. Disabled, reconnecting, failed, connected and locked states appear with appropriate reasons. The tray has no host list while locked. An idle icon has no dot, a connected host produces green, and failure or waiting for unlock is red. Closing the window normally hides it. If tray creation fails, close quits; when a tray exists but the desktop does not show icons, launching the app again shows the window. macOS uses the menu bar without a Dock icon. A quit or handled termination closes app-owned masters and sockets, leaving connections opened independently by a terminal. On Linux restart may clean up masters from the prior instance only after verifying their process ownership. Remember enabled hosts per machine and restart eligible ones after unlock; failed initial connection is turned off. Test close-window followed by Quit while a terminal is reusing the master.

## Quick Secrets

### F-015 Copy a connected host's named secret

**Supported**. Save an extra secret under a per-host unique name up to 64 characters. Picker defaults to Ctrl+Alt+K and Repeat to Ctrl+Alt+J. The picker groups connected hosts, filters by host or secret name, supports keyboard selection and dismisses on Escape or focus loss. Copy uses the selected secret by ID without returning its value to the web view. Repeat only applies while the remembered host is connected; locking, disabling, removing or switching stores forgets it. A locked shortcut shows Unlock. Test picking after one host disconnects and verify its secrets are unavailable.

### F-016 Integrate shortcuts and expire clipboard safely

**Supported**. Shortcut settings can be edited. X11 and macOS register available hotkeys and report conflicts; a Wayland portal may own its bindings after setup, and without it bind the documented `sshable pick` and `sshable repeat` commands manually. Copy uses the regular clipboard, with a supported sensitive type, and defaults to a 30-second timeout configurable from 5 to 600 seconds. Clear on lock/quit/timeout only if the clipboard still holds that copy. Other clipboard managers may ignore sensitivity metadata. Copy a new value manually before timeout and verify SSHable leaves that newer value in place.

## Open Questions

- F-003 and F-013. Physical FIDO2 devices, PIN/touch recovery and hardware interoperability still need real-device checks.
- F-006 and F-016. Desktop trigger availability, Wayland portal key handling and clipboard manager behavior need physical GNOME/KDE/Xfce/Cinnamon/Sway and macOS session checks.
- F-012. Verify that every reason path uses local typed state, including authentication and host-key errors. Current documentation and code indicate local classification; the older issue still tracks closure evidence.
- Keep each pending hardening proposal in the owner-gated security follow-up until approved and independently validated. No additional authorized viewer or synchronization behavior is established.
