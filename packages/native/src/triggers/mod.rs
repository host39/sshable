//! Lock triggers (#32, ADR-002): the store locks before the machine sleeps, when the screen
//! locks, and after the session has been idle for `idleLockMinutes`. Each source calls the app's
//! `lock` with the [`Trigger`]; what enabled connections do then follows `whileLocked` (#14).

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
pub use crate::triggers::linux::watch_locks;
#[cfg(target_os = "macos")]
pub use crate::triggers::macos::watch_locks;

use std::time::Duration;

/// How often the idle time is read: the lock comes at most this late.
const IDLE_POLL: Duration = Duration::from_secs(15);

/// Whether a Linux desktop can currently supply a lock trigger.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Availability {
    Unavailable,
    #[default]
    Checking,
    DesktopDependent,
    Available,
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockAvailability {
    pub sleep: Availability,
    pub screen_lock: Availability,
    pub idle: Availability,
}

#[derive(Default)]
pub struct LockMonitor {
    #[cfg(target_os = "linux")]
    pub(crate) sources: std::sync::Mutex<[Availability; 4]>,
}

impl LockMonitor {
    #[cfg(target_os = "linux")]
    pub fn availability(&self) -> LockAvailability {
        let sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        LockAvailability {
            sleep: sources[0],
            screen_lock: sources[1].max(sources[2]),
            idle: sources[3],
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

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
