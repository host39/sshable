//! Lock triggers on macOS.
//!
//! | Trigger | Source |
//! | --- | --- |
//! | Sleep | `NSWorkspaceWillSleepNotification`: macOS waits for the answer before it sleeps |
//! | Screen lock | the `com.apple.screenIsLocked` notification, and switching to another user |
//! | Idle | seconds since the last input of any kind, from Core Graphics |

use std::sync::mpsc::channel;
use std::time::Duration;

use crate::triggers::{IDLE_POLL, Trigger, idle};

/// The longest a sleep waits for the store to lock. macOS itself waits 30 seconds.
const SLEEP_WAIT: Duration = Duration::from_secs(10);

/// Starts every lock trigger. Call it on the main thread, which delivers the notifications.
/// `timeout` reads the idle timeout at each poll, `None` for never, so a change in the settings
/// applies at once. The triggers stay for the life of the process.
pub fn watch_locks(
    timeout: impl Fn() -> Option<Duration> + Send + 'static,
    lock: impl Fn(Trigger) + Send + Sync + Clone + 'static,
    _monitor: std::sync::Arc<crate::triggers::LockMonitor>,
) {
    let sleeping = lock.clone();
    sshable_macos::on_sleep(move || {
        let (done, locked) = channel();
        let lock = sleeping.clone();
        spawn("sleep", move || {
            lock(Trigger::Sleep);
            let _ = done.send(());
        });
        if locked.recv_timeout(SLEEP_WAIT).is_err() {
            tracing::warn!("native.lock.sleep-unfinished");
        }
    });
    let locking = lock.clone();
    sshable_macos::on_screen_lock(move || {
        let lock = locking.clone();
        spawn("screen-lock", move || lock(Trigger::ScreenLock));
    });
    spawn("idle", move || {
        let readings = std::iter::repeat_with(|| {
            std::thread::sleep(IDLE_POLL);
            (sshable_macos::idle(), timeout())
        });
        idle(readings, &lock);
    });
}

/// Locking waits for the store, which an unlock holds for about a second, and the main thread must
/// not hold the store's lock while another thread asks it for something: so it runs on a thread.
fn spawn(name: &'static str, job: impl FnOnce() + Send + 'static) {
    let started = std::thread::Builder::new()
        .name(format!("sshable-{name}"))
        .spawn(job);
    if let Err(error) = started {
        tracing::warn!(source = name, error = %error, "native.lock.trigger-failed");
    }
}
