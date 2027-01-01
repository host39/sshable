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

use std::sync::Arc;
use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};
use zbus::MatchRule;
use zbus::blocking::connection::Builder as ConnectionBuilder;
use zbus::blocking::fdo::DBusProxy;
use zbus::blocking::proxy::Builder as ProxyBuilder;
use zbus::blocking::{Connection, MessageIterator, Proxy};
use zbus::message::{Message, Type};
use zbus::names::BusName;
use zbus::proxy::CacheProperties;
use zbus::zvariant::{OwnedFd, OwnedObjectPath, OwnedValue};

use crate::triggers::{Availability, IDLE_POLL, LockMonitor, Trigger, idle};

const DBUS_METHOD_TIMEOUT: Duration = Duration::from_secs(2);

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
    monitor: Arc<LockMonitor>,
) {
    let sleeping = lock.clone();
    watch_system("sleep", Arc::clone(&monitor), 0, move |report| {
        let system = ConnectionBuilder::system()?
            .method_timeout(DBUS_METHOD_TIMEOUT)
            .build()?;
        let manager = Proxy::new(&system, logind_owner(&system)?, MANAGER_PATH, MANAGER)?;
        let events = logind_events(&system, &manager, MANAGER, "PrepareForSleep")?
            .filter_map(|message| message.body().deserialize::<bool>().ok());
        report(Availability::DesktopDependent);
        let inhibit = || {
            let delay = manager
                .call::<_, _, OwnedFd>(
                    "Inhibit",
                    &("sleep", "SSHable", "Lock the store before sleep", "delay"),
                )
                .inspect_err(|error| tracing::warn!(error = %error, "native.lock.inhibit-failed"))
                .ok();
            report(if delay.is_some() {
                Availability::Available
            } else {
                Availability::DesktopDependent
            });
            delay
        };
        sleep(events, inhibit, &sleeping);
        Ok(())
    });
    let locking = lock.clone();
    watch_system("screen-lock", Arc::clone(&monitor), 1, move |report| {
        let system = ConnectionBuilder::system()?
            .method_timeout(DBUS_METHOD_TIMEOUT)
            .build()?;
        let session = session(&system)?;
        let hints = logind_events(
            &system,
            &session,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )?
        .filter_map(|message| {
            let (interface, changed, invalidated) = message
                .body()
                .deserialize::<(
                    String,
                    std::collections::HashMap<String, OwnedValue>,
                    Vec<String>,
                )>()
                .ok()?;
            if interface != SESSION {
                return None;
            }
            if let Some(value) = changed.get("LockedHint") {
                return bool::try_from(value).ok();
            }
            if invalidated.iter().any(|name| name == "LockedHint") {
                return session.get_property::<bool>("LockedHint").ok();
            }
            None
        });
        report(Availability::DesktopDependent);
        screen(hints, &|trigger| {
            report(Availability::Available);
            locking(trigger);
        });
        Ok(())
    });
    let requested = lock.clone();
    watch_system("lock-request", Arc::clone(&monitor), 2, move |report| {
        let system = ConnectionBuilder::system()?
            .method_timeout(DBUS_METHOD_TIMEOUT)
            .build()?;
        let session = session(&system)?;
        let requests = logind_events(&system, &session, SESSION, "Lock")?.map(|_| true);
        report(Availability::DesktopDependent);
        screen(requests, &|trigger| {
            report(Availability::Available);
            requested(trigger);
        });
        Ok(())
    });
    let idle_monitor = Arc::clone(&monitor);
    if !spawn("idle", move || {
        let mut source = None;
        let readings = std::iter::from_fn(|| {
            std::thread::sleep(IDLE_POLL);
            let reading = poll_idle(
                &mut source,
                Idle::find_desktop,
                Idle::find_logind,
                Idle::read,
            );
            let availability = match source {
                Some(IdleSource::Desktop(_)) => Availability::Available,
                Some(IdleSource::Fallback(_)) => Availability::DesktopDependent,
                None => Availability::Unavailable,
            };
            publish(&idle_monitor, 3, "idle", availability);
            Some(reading)
        })
        .flatten()
        .map(|reading| (reading, timeout()));
        idle(readings, &lock);
    }) {
        publish(&monitor, 3, "idle", Availability::Unavailable);
    }
}

fn publish(monitor: &LockMonitor, slot: usize, name: &str, availability: Availability) {
    let mut sources = monitor
        .sources
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if sources[slot] != availability {
        sources[slot] = availability;
        if availability == Availability::Unavailable {
            tracing::warn!(source = name, "native.lock.trigger-unavailable");
        }
    }
}

/// Retry when the system bus is missing or an existing subscription ends.
fn watch_system(
    name: &'static str,
    monitor: Arc<LockMonitor>,
    slot: usize,
    watch: impl Fn(&dyn Fn(Availability)) -> zbus::Result<()> + Send + 'static,
) {
    let worker = Arc::clone(&monitor);
    if !spawn(name, move || {
        let report = |value| publish(&worker, slot, name, value);
        loop {
            let _ = watch(&report);
            report(Availability::Unavailable);
            std::thread::sleep(IDLE_POLL);
        }
    }) {
        publish(&monitor, slot, name, Availability::Unavailable);
    }
}

fn spawn(name: &'static str, job: impl FnOnce() + Send + 'static) -> bool {
    std::thread::Builder::new()
        .name(format!("sshable-{name}"))
        .spawn(job)
        .inspect_err(
            |error| tracing::warn!(source = name, error = %error, "native.lock.trigger-failed"),
        )
        .is_ok()
}

/// Listen to a particular logind instance and end the stream when that owner leaves.
fn logind_events(
    system: &Connection,
    proxy: &Proxy<'_>,
    interface: &'static str,
    member: &'static str,
) -> zbus::Result<impl Iterator<Item = Message> + use<>> {
    let messages = MessageIterator::from(system);
    let bus = DBusProxy::new(system)?;
    let ownership = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender("org.freedesktop.DBus")?
        .interface("org.freedesktop.DBus")?
        .member("NameOwnerChanged")?
        .path("/org/freedesktop/DBus")?
        .add_arg(LOGIND)?
        .build();
    bus.add_match_rule(ownership.clone())?;
    let owner = bus.get_name_owner(BusName::try_from(LOGIND)?)?;
    if proxy.destination().as_str() != owner.as_str() {
        return Err(zbus::Error::Failure(
            "logind changed owners during discovery".to_owned(),
        ));
    }
    let signal = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(proxy.destination().to_owned())?
        .interface(interface)?
        .member(member)?
        .path(proxy.path().to_owned())?
        .build();
    bus.add_match_rule(signal.clone())?;
    Ok(messages
        .map_while(Result::ok)
        .take_while(move |message| !ownership.matches(message).unwrap_or(false))
        .filter(move |message| signal.matches(message).unwrap_or(false)))
}

/// The logind session SSHable runs in, or the user's display session when SSHable runs outside
/// one (started by a user service).
fn session(system: &Connection) -> zbus::Result<Proxy<'static>> {
    let owner = logind_owner(system)?;
    let path = session_path(system, &owner)?;
    ProxyBuilder::<Proxy>::new(system)
        .destination(owner)?
        .path(path)?
        .interface(SESSION)?
        .cache_properties(CacheProperties::No)
        .build()
}

fn logind_owner(system: &Connection) -> zbus::Result<String> {
    let bus = DBusProxy::new(system)?;
    Ok(bus.get_name_owner(BusName::try_from(LOGIND)?)?.to_string())
}

fn session_path(system: &Connection, owner: &str) -> zbus::Result<OwnedObjectPath> {
    let manager = Proxy::new(system, owner.to_owned(), MANAGER_PATH, MANAGER)?;
    match manager.call::<_, _, OwnedObjectPath>("GetSessionByPID", &(std::process::id())) {
        Ok(path) => Ok(path),
        Err(_) => {
            let user = manager
                .call::<_, _, OwnedObjectPath>("GetUser", &(rustix::process::getuid().as_raw()))?;
            let user = Proxy::new(system, owner.to_owned(), user, USER)?;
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
            .method_timeout(DBUS_METHOD_TIMEOUT)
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
            .method_timeout(DBUS_METHOD_TIMEOUT)
            .build()
            .ok()?;
        let owner = logind_owner(&bus).ok()?;
        let path = session_path(&bus, &owner).ok()?;
        // A cached hint can survive a service failure and make a dead reader look usable.
        let proxy = ProxyBuilder::<Proxy>::new(&bus)
            .destination(owner)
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
                if logind_owner(proxy.connection()).ok()?.as_str() != proxy.destination().as_str() {
                    return None;
                }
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
    fn logind_readers_reject_a_proxy_from_a_previous_owner() {
        use std::io::{BufRead, BufReader};
        use std::process::{Child, Command, Stdio};

        struct IdleFixture;

        #[zbus::interface(name = "org.freedesktop.login1.Session")]
        impl IdleFixture {
            #[zbus(property)]
            fn idle_hint(&self) -> bool {
                false
            }
        }

        struct BusProcess(Child);

        impl Drop for BusProcess {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut daemon = BusProcess(
            Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address=1"])
                .stdout(Stdio::piped())
                .spawn()
                .expect("private D-Bus daemon"),
        );
        let mut address = String::new();
        BufReader::new(daemon.0.stdout.take().expect("address output"))
            .read_line(&mut address)
            .expect("private bus address");
        let address = address.trim();
        let observer = ConnectionBuilder::address(address)
            .expect("address")
            .build()
            .expect("observer");
        let idle_path = "/org/freedesktop/login1/session/test";
        let old = ConnectionBuilder::address(address)
            .expect("address")
            .serve_at(idle_path, IdleFixture)
            .expect("idle properties")
            .name(LOGIND)
            .expect("name")
            .build()
            .expect("old owner");
        let proxy = Proxy::new(
            &observer,
            logind_owner(&observer).expect("owner"),
            MANAGER_PATH,
            MANAGER,
        )
        .expect("proxy");
        let idle_proxy = ProxyBuilder::<Proxy>::new(&observer)
            .destination(logind_owner(&observer).expect("owner"))
            .expect("destination")
            .path(idle_path)
            .expect("path")
            .interface(SESSION)
            .expect("interface")
            .cache_properties(CacheProperties::No)
            .build()
            .expect("proxy to idle properties");
        let idle = Idle::Logind(idle_proxy.clone());
        assert_eq!(idle.read(), Some(Duration::ZERO));

        old.release_name(LOGIND).expect("release well-known name");
        let _new = ConnectionBuilder::address(address)
            .expect("address")
            .name(LOGIND)
            .expect("name")
            .build()
            .expect("new owner");
        assert!(matches!(
            logind_events(&observer, &proxy, MANAGER, "PrepareForSleep"),
            Err(zbus::Error::Failure(_))
        ));
        assert!(
            !idle_proxy
                .get_property::<bool>("IdleHint")
                .expect("old owner still answers")
        );
        assert_eq!(idle.read(), None);
    }

    #[test]
    fn idle_status_follows_the_selected_source() {
        let monitor = LockMonitor::default();
        assert_eq!(monitor.availability().idle, Availability::Checking);
        publish(&monitor, 3, "idle", Availability::DesktopDependent);
        assert_eq!(monitor.availability().idle, Availability::DesktopDependent);
        publish(&monitor, 3, "idle", Availability::Available);
        assert_eq!(monitor.availability().idle, Availability::Available);
        publish(&monitor, 3, "idle", Availability::Unavailable);
        assert_eq!(monitor.availability().idle, Availability::Unavailable);
    }

    #[test]
    fn a_working_screen_lock_source_takes_precedence() {
        let monitor = LockMonitor::default();
        publish(&monitor, 1, "screen-lock", Availability::Unavailable);
        assert_eq!(monitor.availability().screen_lock, Availability::Checking);
        publish(&monitor, 2, "lock-request", Availability::Available);
        assert_eq!(monitor.availability().screen_lock, Availability::Available);
        publish(&monitor, 2, "lock-request", Availability::Unavailable);
        assert_eq!(
            monitor.availability().screen_lock,
            Availability::Unavailable
        );
    }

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
