# Locking

The store can lock automatically on sleep, screen lock, and inactivity when the desktop provides those signals. While the store is unlocked, SSHable tries to keep secret memory out of swap (#32, [ADR-002](adr/002-encrypted-store.md)). `packages/native/src/triggers/` and `packages/native/src/store/pin.rs` hold the code.

## Lock Triggers

`watch_locks` watches every source and calls the app's lock function with the trigger. On Linux, sleep and screen-lock watchers retry if the system bus is missing or a subscription ends. Idle detection keeps looking if no source answers and prefers a desktop source over the logind hint when one becomes available.

| Trigger | Linux |
| --- | --- |
| Sleep | logind `PrepareForSleep` on the system bus. SSHable holds a delay inhibitor and releases it only after the store locked, so the store lock runs before hibernation where logind grants the delay |
| Screen lock | The logind session's `LockedHint` turning true (GNOME and KDE set it), and the session's `Lock` signal (`loginctl lock-session`) |
| Idle | The session's idle time, read every 15 seconds: GNOME's Mutter idle monitor, else `org.freedesktop.ScreenSaver.GetSessionIdleTime` (KDE and others), else the logind session's `IdleHint`. The store locks once when it reaches `idleLockMinutes` and again only after the person came back |

| Trigger | macOS |
| --- | --- |
| Sleep | The workspace's will-sleep notification. The sleep waits until the store locked, at most 10 seconds |
| Screen lock | The `com.apple.screenIsLocked` notification, and switching to another user |
| Idle | The seconds since the last keyboard, mouse or trackpad input, read every 15 seconds |

On Linux the session is the logind session SSHable runs in, or the user's display session when SSHable was started outside one, such as by a user service.

`idleLockMinutes` in `settings.json` sets the idle timeout: 15 by default, 0 never locks on idle. Each trigger calls `Store::lock`; what enabled connections do then follows `whileLocked` (#14). The app (#19) passes `App::lock` in and reads the idle timeout at each poll, so a change in Settings applies at once. Locking cancels sign-ins, including Test Connection and [security key](security-keys.md) prompts, and clears quick secrets from the clipboard. SSHable waits up to two seconds for cancelled sign-ins and store security key requests to finish. A blocked OS or hardware operation can take longer, in which case SSHable logs `native.connection.cancel-timeout` and finishes locking.

## Linux Desktop Status

Settings reports sleep, screen lock, and idle separately. **Depends on your desktop** means SSHable can observe a signal or hint, and the session must provide it for locking to work. This includes the logind idle hint, which some desktops never set. For sleep, this status also covers an active subscription without a delay inhibitor. When all three sources are unavailable, Hosts offers a reminder to lock the store by hand.

The signal handlers and idle recovery can be checked with a private D-Bus session. Full desktop checks on GNOME, KDE, Xfce, Cinnamon, and Sway remain pending. Wayland's ext-idle-notify is a candidate where the compositor advertises it. It needs a Wayland session and support from the running compositor, so SSHable does not count it as an available trigger today.

## Recovering Settings

If SSHable cannot read some machine settings, the window reports the problem and gives the path of the preserved copy. It keeps settings that can be read. When the idle timeout or lock policy cannot be read, SSHable uses 15 minutes and closes connections on lock. If the store path was lost, open the existing store before creating one.

## Memory

| Protection | How |
| --- | --- |
| No swap | While unlocked, the pages holding the data key and every string of the decrypted body are locked with `mlock` through `region`, whose guard unlocks on drop, so this needs no unsafe code. Locks are per page and do not nest, so a save unlocks the old pages before locking the new ones |
| No dumps | `harden` makes the process non-dumpable (on macOS it refuses debuggers with `PT_DENY_ATTACH`) and sets its core limit to zero at start, so `MADV_DONTDUMP` is not needed |
| Wiped | Locking drops the key and the body, which zeroize their memory, then unlocks the pages |

Locking pages is best effort: past `RLIMIT_MEMLOCK` (commonly 8 MiB, far more than a store needs) the rest stays swappable and SSHable logs `native.store.memory.lock-failed`. The padded plaintext while the body is parsed, copies a move leaves on the stack and the Argon2id working memory are not locked; the argon2 crate wipes its memory when done.

## Tests

The handlers of each trigger run against fake signal sources: sleep locks before releasing its inhibitor and takes a new one after waking, every screen lock locks, and idle locks once per absence. A pinned buffer shows up in `VmLck`. On macOS the tests post the sleep and user switch notifications themselves, and the release workflow posts the screen lock one to the installed app.
