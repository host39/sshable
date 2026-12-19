//! Lock triggers (#32, ADR-002): the store locks before the machine sleeps, when the screen
//! locks, and after the session has been idle for `idleLockMinutes`. Each source runs on its own
//! thread and calls the app's `lock` with the [`Trigger`]; what enabled connections do then
//! follows `whileLocked` (#14).
//!
//! | Trigger | Source |
//! | --- | --- |
//! | Sleep | logind `PrepareForSleep`, with a delay inhibitor so the lock finishes first |
//! | Screen lock | the logind session's `LockedHint` turning true, and its `Lock` signal |
//! | Idle | GNOME's Mutter idle monitor, else `org.freedesktop.ScreenSaver.GetSessionIdleTime`, else the logind session's `IdleHint`, read every [`IDLE_POLL`] |
//!
//! A source the desktop lacks is logged once and skipped; the others keep working.

use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedFd, OwnedObjectPath};

/// How often the idle time is read: the lock comes at most this late.
const IDLE_POLL: Duration = Duration::from_secs(15);

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const USER: &str = "org.freedesktop.login1.User";

/// Why the store locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// The machine is about to suspend or hibernate.
    Sleep,
    /// The screen locked.
    ScreenLock,
    /// The session was idle for the configured time.
    Idle,
}

/// Starts every lock trigger the desktop offers. `timeout` reads the idle timeout at each poll,
/// `None` for never, so a change in the settings applies at once. The threads run for the life of
/// the process.
pub fn watch_locks(
    timeout: impl Fn() -> Option<Duration> + Send + 'static,
    lock: impl Fn(Trigger) + Send + Sync + Clone + 'static,
) {
    let sleeping = lock.clone();
    spawn("sleep", move || {
        let system = Connection::system()?;
        let manager = Proxy::new(&system, LOGIND, MANAGER_PATH, MANAGER)?;
        let events = manager
            .receive_signal("PrepareForSleep")?
            .filter_map(|message| message.body().deserialize::<bool>().ok());
        let inhibit = || {
            manager
                .call::<_, _, OwnedFd>(
                    "Inhibit",
                    &("sleep", "SSHable", "Lock the store before sleep", "delay"),
                )
                .inspect_err(|error| tracing::warn!(error = %error, "native.lock.inhibit-failed"))
                .ok()
        };
        sleep(events, inhibit, &sleeping);
        Ok(())
    });
    let locking = lock.clone();
    spawn("screen-lock", move || {
        let system = Connection::system()?;
        let session = session(&system)?;
        let hints = session
            .receive_property_changed::<bool>("LockedHint")
            .filter_map(|change| change.get().ok());
        screen(hints, &locking);
        Ok(())
    });
    let requested = lock.clone();
    spawn("lock-request", move || {
        let system = Connection::system()?;
        let session = session(&system)?;
        let requests = session.receive_signal("Lock")?.map(|_| true);
        screen(requests, &requested);
        Ok(())
    });
    spawn("idle", move || {
        let reader = Idle::find()?;
        let readings = std::iter::from_fn(|| {
            std::thread::sleep(IDLE_POLL);
            Some(reader.read())
        })
        .flatten()
        .map(|reading| (reading, timeout()));
        idle(readings, &lock);
        Ok(())
    });
}

/// Runs one trigger source on a named thread and logs when the desktop does not offer it.
fn spawn(name: &'static str, source: impl FnOnce() -> zbus::Result<()> + Send + 'static) {
    let started = std::thread::Builder::new()
        .name(format!("sshable-{name}"))
        .spawn(move || {
            if let Err(error) = source() {
                tracing::warn!(source = name, error = %error, "native.lock.trigger-unavailable");
            }
        });
    if let Err(error) = started {
        tracing::warn!(source = name, error = %error, "native.lock.trigger-failed");
    }
}

/// The logind session SSHable runs in, or the user's display session when SSHable runs outside
/// one (started by a user service).
fn session(system: &Connection) -> zbus::Result<Proxy<'static>> {
    let manager = Proxy::new(system, LOGIND, MANAGER_PATH, MANAGER)?;
    let path = match manager.call::<_, _, OwnedObjectPath>("GetSessionByPID", &(std::process::id()))
    {
        Ok(path) => path,
        Err(_) => {
            let user = manager
                .call::<_, _, OwnedObjectPath>("GetUser", &(rustix::process::getuid().as_raw()))?;
            let user = Proxy::new(system, LOGIND, user, USER)?;
            user.get_property::<(String, OwnedObjectPath)>("Display")?.1
        }
    };
    Proxy::new(system, LOGIND, path, SESSION)
}

/// Locks on each `PrepareForSleep(true)` and only then releases the delay inhibitor, so the
/// store is locked before memory is written to disk. Takes a new inhibitor after waking.
fn sleep<D>(
    events: impl Iterator<Item = bool>,
    mut inhibit: impl FnMut() -> Option<D>,
    lock: &dyn Fn(Trigger),
) {
    let mut delay = inhibit();
    for starting in events {
        if starting {
            lock(Trigger::Sleep);
            drop(delay.take());
        } else if delay.is_none() {
            delay = inhibit();
        }
    }
}

/// Locks each time the screen turns locked.
fn screen(locked: impl Iterator<Item = bool>, lock: &dyn Fn(Trigger)) {
    for locked in locked {
        if locked {
            lock(Trigger::ScreenLock);
        }
    }
}

/// Locks once when the idle time reaches the limit read with it, and again only after the person
/// was back. A `None` limit never locks.
fn idle(readings: impl Iterator<Item = (Duration, Option<Duration>)>, lock: &dyn Fn(Trigger)) {
    let mut fired = false;
    for (idle, limit) in readings {
        if limit.is_none_or(|limit| idle < limit) {
            fired = false;
        } else if !fired {
            fired = true;
            lock(Trigger::Idle);
        }
    }
}

/// Where the session's idle time comes from.
enum Idle {
    /// GNOME: milliseconds since the last input.
    Mutter(Proxy<'static>),
    /// KDE and other desktops with the freedesktop screensaver interface: milliseconds.
    ScreenSaver(Proxy<'static>),
    /// The logind session's idle hint, which the desktop sets after its own idle delay.
    Logind(Proxy<'static>),
}

impl Idle {
    /// The first source that answers.
    fn find() -> zbus::Result<Self> {
        let bus = Connection::session()?;
        let mutter = Proxy::new(
            &bus,
            "org.gnome.Mutter.IdleMonitor",
            "/org/gnome/Mutter/IdleMonitor/Core",
            "org.gnome.Mutter.IdleMonitor",
        )?;
        let mutter = Self::Mutter(mutter);
        if mutter.read().is_some() {
            return Ok(mutter);
        }
        let saver = Proxy::new(
            &bus,
            "org.freedesktop.ScreenSaver",
            "/org/freedesktop/ScreenSaver",
            "org.freedesktop.ScreenSaver",
        )?;
        let saver = Self::ScreenSaver(saver);
        if saver.read().is_some() {
            return Ok(saver);
        }
        let logind = Self::Logind(session(&Connection::system()?)?);
        if logind.read().is_some() {
            return Ok(logind);
        }
        Err(zbus::Error::Failure("no idle time source".to_owned()))
    }

    fn read(&self) -> Option<Duration> {
        match self {
            Self::Mutter(proxy) => proxy
                .call::<_, _, u64>("GetIdletime", &())
                .ok()
                .map(Duration::from_millis),
            Self::ScreenSaver(proxy) => proxy
                .call::<_, _, u32>("GetSessionIdleTime", &())
                .ok()
                .map(|millis| Duration::from_millis(millis.into())),
            Self::Logind(proxy) => {
                if !proxy.get_property::<bool>("IdleHint").ok()? {
                    return Some(Duration::ZERO);
                }
                let since = proxy.get_property::<u64>("IdleSinceHintMonotonic").ok()?;
                let now = clock_gettime(ClockId::Monotonic);
                let now = u64::try_from(now.tv_sec).ok()? * 1_000_000
                    + u64::try_from(now.tv_nsec).ok()? / 1_000;
                Some(Duration::from_micros(now.saturating_sub(since)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    #[test]
    fn sleep_locks_before_releasing_the_inhibitor_and_takes_a_new_one_after_waking() {
        let log = RefCell::new(Vec::new());
        struct Delay<'a>(&'a RefCell<Vec<&'static str>>);
        impl Drop for Delay<'_> {
            fn drop(&mut self) {
                self.0.borrow_mut().push("released");
            }
        }
        let inhibit = || {
            log.borrow_mut().push("inhibited");
            Some(Delay(&log))
        };
        let lock = |trigger: Trigger| {
            assert_eq!(trigger, Trigger::Sleep);
            log.borrow_mut().push("locked");
        };
        sleep([true, false, true].into_iter(), inhibit, &lock);
        assert_eq!(
            *log.borrow(),
            [
                "inhibited",
                "locked",
                "released",
                "inhibited",
                "locked",
                "released"
            ]
        );
    }

    #[test]
    fn sleep_still_locks_without_an_inhibitor() {
        let locks = RefCell::new(0);
        sleep([true, false, true].into_iter(), || None::<()>, &|_| {
            *locks.borrow_mut() += 1
        });
        assert_eq!(*locks.borrow(), 2);
    }

    #[test]
    fn the_screen_locking_locks_the_store() {
        let locks = RefCell::new(Vec::new());
        screen([false, true, false, true].into_iter(), &|trigger| {
            locks.borrow_mut().push(trigger);
        });
        assert_eq!(*locks.borrow(), [Trigger::ScreenLock, Trigger::ScreenLock]);
    }

    #[test]
    fn idle_locks_once_per_absence() {
        let minutes = |minutes: u64| Duration::from_secs(minutes * 60);
        let locks = RefCell::new(0);
        idle(
            [1, 14, 15, 16, 40, 0, 3, 15, 20]
                .map(|reading| (minutes(reading), Some(minutes(15))))
                .into_iter(),
            &|trigger| {
                assert_eq!(trigger, Trigger::Idle);
                *locks.borrow_mut() += 1;
            },
        );
        assert_eq!(*locks.borrow(), 2);
    }
}
