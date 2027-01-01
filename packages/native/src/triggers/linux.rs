//! Lock triggers on Linux, from logind and the desktop over D-Bus. Each source runs on its own
//! thread.
//!
//! | Trigger | Source |
//! | --- | --- |
//! | Sleep | logind `PrepareForSleep`, with a delay inhibitor so the lock finishes first |
//! | Screen lock | the logind session's `LockedHint` turning true, and its `Lock` signal |
//! | Idle | GNOME's Mutter idle monitor, else `org.freedesktop.ScreenSaver.GetSessionIdleTime`, else the logind session's `IdleHint` |
//!
//! Idle source discovery continues while the desktop has no working source.

use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};
use zbus::blocking::connection::Builder as ConnectionBuilder;
use zbus::blocking::proxy::Builder as ProxyBuilder;
use zbus::blocking::{Connection, Proxy};
use zbus::proxy::CacheProperties;
use zbus::zvariant::{OwnedFd, OwnedObjectPath};

use crate::triggers::{IDLE_POLL, Trigger, idle};

const IDLE_METHOD_TIMEOUT: Duration = Duration::from_secs(2);

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const USER: &str = "org.freedesktop.login1.User";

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
        let mut source = None;
        let readings = std::iter::from_fn(|| {
            std::thread::sleep(IDLE_POLL);
            Some(poll_idle(
                &mut source,
                Idle::find_desktop,
                Idle::find_logind,
                Idle::read,
            ))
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
    Proxy::new(system, LOGIND, session_path(system)?, SESSION)
}

fn session_path(system: &Connection) -> zbus::Result<OwnedObjectPath> {
    let manager = Proxy::new(system, LOGIND, MANAGER_PATH, MANAGER)?;
    match manager.call::<_, _, OwnedObjectPath>("GetSessionByPID", &(std::process::id())) {
        Ok(path) => Ok(path),
        Err(_) => {
            let user = manager
                .call::<_, _, OwnedObjectPath>("GetUser", &(rustix::process::getuid().as_raw()))?;
            let user = Proxy::new(system, LOGIND, user, USER)?;
            Ok(user.get_property::<(String, OwnedObjectPath)>("Display")?.1)
        }
    }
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

/// Where the session's idle time comes from.
enum Idle {
    /// GNOME: milliseconds since the last input.
    Mutter(Proxy<'static>),
    /// KDE and other desktops with the freedesktop screensaver interface: milliseconds.
    ScreenSaver(Proxy<'static>),
    /// The logind session's idle hint, which the desktop sets after its own idle delay.
    Logind(Proxy<'static>),
}

/// The logind hint is a fallback. Prefer a desktop source as soon as it answers,
/// and discard a reader that no longer responds so a restarted service can be found.
enum IdleSource<R> {
    Desktop(R),
    Fallback(R),
}

fn poll_idle<R>(
    source: &mut Option<IdleSource<R>>,
    desktop: impl FnOnce() -> Option<(R, Duration)>,
    fallback: impl FnOnce() -> Option<(R, Duration)>,
    read: impl Fn(&R) -> Option<Duration>,
) -> Option<Duration> {
    if let Some(IdleSource::Desktop(reader)) = source
        && let Some(reading) = read(reader)
    {
        return Some(reading);
    }
    if let Some((reader, reading)) = desktop() {
        *source = Some(IdleSource::Desktop(reader));
        return Some(reading);
    }
    if let Some(IdleSource::Fallback(reader)) = source
        && let Some(reading) = read(reader)
    {
        return Some(reading);
    }
    *source = None;
    let (reader, reading) = fallback()?;
    *source = Some(IdleSource::Fallback(reader));
    Some(reading)
}

impl Idle {
    fn find_desktop() -> Option<(Self, Duration)> {
        let bus = ConnectionBuilder::session()
            .ok()?
            .method_timeout(IDLE_METHOD_TIMEOUT)
            .build()
            .ok()?;
        let mutter = Idle::Mutter(
            Proxy::new(
                &bus,
                "org.gnome.Mutter.IdleMonitor",
                "/org/gnome/Mutter/IdleMonitor/Core",
                "org.gnome.Mutter.IdleMonitor",
            )
            .ok()?,
        );
        if let Some(reading) = mutter.read() {
            return Some((mutter, reading));
        }
        let saver = Idle::ScreenSaver(
            Proxy::new(
                &bus,
                "org.freedesktop.ScreenSaver",
                "/org/freedesktop/ScreenSaver",
                "org.freedesktop.ScreenSaver",
            )
            .ok()?,
        );
        let reading = saver.read()?;
        Some((saver, reading))
    }

    fn find_logind() -> Option<(Self, Duration)> {
        let bus = ConnectionBuilder::system()
            .ok()?
            .method_timeout(IDLE_METHOD_TIMEOUT)
            .build()
            .ok()?;
        let path = session_path(&bus).ok()?;
        // A cached hint can survive a service failure and make a dead reader look usable.
        let proxy = ProxyBuilder::<Proxy>::new(&bus)
            .destination(LOGIND)
            .ok()?
            .path(path)
            .ok()?
            .interface(SESSION)
            .ok()?
            .cache_properties(CacheProperties::No)
            .build()
            .ok()?;
        let reader = Self::Logind(proxy);
        let reading = reader.read()?;
        Some((reader, reading))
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
    fn idle_can_lock_when_a_source_appears_after_startup() {
        let limit = Duration::from_secs(60);
        let mut source = None;
        let readings = [None, Some(((), limit))].into_iter().filter_map(|desktop| {
            poll_idle(&mut source, || desktop, || None, |_| None)
                .map(|reading| (reading, Some(limit)))
        });
        let locks = RefCell::new(Vec::new());
        idle(readings, &|trigger| locks.borrow_mut().push(trigger));
        assert_eq!(*locks.borrow(), [Trigger::Idle]);
    }

    #[test]
    fn idle_recovers_after_the_desktop_stops_answering() {
        let mut source = None;
        let fallback = Duration::from_secs(3);
        let desktop = Duration::from_secs(17);
        assert_eq!(
            poll_idle(&mut source, || None, || Some((0, fallback)), |_| None),
            Some(fallback)
        );
        assert_eq!(
            poll_idle(
                &mut source,
                || Some((1, desktop)),
                || None,
                |_| Some(fallback)
            ),
            Some(desktop)
        );
        assert_eq!(poll_idle(&mut source, || None, || None, |_| None), None);
        assert!(source.is_none());
        assert_eq!(
            poll_idle(&mut source, || Some((2, desktop)), || None, |_| None),
            Some(desktop)
        );
    }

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
}
