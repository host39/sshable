//! The macOS calls that need `unsafe`, behind safe functions, so every other crate keeps
//! `unsafe_code = "forbid"` (ADR-004). Empty on other systems.
#![cfg(target_os = "macos")]

use std::ffi::c_int;
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::ptr;
use std::time::Duration;

use objc2::rc::Retained;
use objc2::runtime::NSObject;
use objc2::{AnyThread, DefinedClass, define_class, msg_send, sel};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification,
};
use objc2_core_graphics::{CGEventSource, CGEventSourceStateID, CGEventType};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSNotification, NSNotificationSuspensionBehavior, NSString,
};

/// Posted by the login window when the screen locks. Apple does not document it; password managers
/// rely on it.
const SCREEN_LOCKED: &str = "com.apple.screenIsLocked";

/// `kCGAnyInputEventType`.
const ANY_INPUT: CGEventType = CGEventType(u32::MAX);

/// Refuses debuggers of the same user from now on.
pub fn deny_debuggers() -> io::Result<()> {
    // SAFETY: `PT_DENY_ATTACH` ignores the other arguments and touches no memory.
    let result = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, ptr::null_mut(), 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The parent of process `pid`, or `None` when it is gone or belongs to another user.
pub fn parent_of(pid: u32) -> Option<u32> {
    let pid = c_int::try_from(pid).ok()?;
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `info` has room for the `size` bytes the call may write.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: the call filled the whole struct, which is plain numbers and was zeroed before.
    Some(unsafe { info.assume_init() }.pbi_ppid)
}

/// How long ago the person last used the keyboard, mouse or trackpad.
pub fn idle() -> Duration {
    let seconds = CGEventSource::seconds_since_last_event_type(
        CGEventSourceStateID::HIDSystemState,
        ANY_INPUT,
    );
    Duration::try_from_secs_f64(seconds).unwrap_or_default()
}

/// Calls `handler` on the main thread before the machine sleeps. The sleep waits until it returns,
/// at most 30 seconds. It stays for the life of the process.
pub fn on_sleep(handler: impl Fn() + Send + Sync + 'static) {
    let observer = Observer::new(Box::new(handler));
    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: `notified:` takes the notification, the name is a constant, and `keep` leaves the
    // observer alive.
    unsafe {
        center.addObserver_selector_name_object(
            &observer,
            sel!(notified:),
            Some(NSWorkspaceWillSleepNotification),
            None,
        );
    }
    keep(observer);
}

/// Calls `handler` on the main thread when the screen locks or another user takes over the screen.
/// It stays for the life of the process.
pub fn on_screen_lock(handler: impl Fn() + Send + Sync + 'static) {
    let observer = Observer::new(Box::new(handler));
    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: as in `on_sleep`.
    unsafe {
        center.addObserver_selector_name_object(
            &observer,
            sel!(notified:),
            Some(NSWorkspaceSessionDidResignActiveNotification),
            None,
        );
    }
    let center = NSDistributedNotificationCenter::defaultCenter();
    // Delivered at once: an app in the background would otherwise hear of it when it comes back.
    // SAFETY: as in `on_sleep`.
    unsafe {
        center.addObserver_selector_name_object_suspensionBehavior(
            &observer,
            sel!(notified:),
            Some(&NSString::from_str(SCREEN_LOCKED)),
            None,
            NSNotificationSuspensionBehavior::DeliverImmediately,
        );
    }
    keep(observer);
}

/// Notification centers do not hold their observers, and these are never removed.
fn keep(observer: Retained<Observer>) {
    std::mem::forget(observer);
}

type Handler = Box<dyn Fn() + Send + Sync>;

define_class!(
    // SAFETY: `NSObject` has no requirements on subclasses, and `Observer` has no `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "SSHableObserver"]
    #[ivars = Handler]
    struct Observer;

    impl Observer {
        // SAFETY: the signature notification centers call.
        #[unsafe(method(notified:))]
        fn notified(&self, _notification: &NSNotification) {
            (self.ivars())();
        }
    }
);

impl Observer {
    fn new(handler: Handler) -> Retained<Self> {
        let this = Self::alloc().set_ivars(handler);
        // SAFETY: `NSObject`'s `init` takes nothing and returns the object.
        unsafe { msg_send![super(this), init] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn knows_the_parent() {
        assert_eq!(
            parent_of(std::process::id()),
            Some(std::os::unix::process::parent_id())
        );
        assert_eq!(parent_of(u32::MAX), None);
    }

    #[test]
    fn hears_of_sleep_and_of_another_user() {
        let calls = Arc::new([AtomicU32::new(0), AtomicU32::new(0)]);
        let count = |index: usize| {
            let calls = Arc::clone(&calls);
            move || {
                calls[index].fetch_add(1, Ordering::SeqCst);
            }
        };
        on_sleep(count(0));
        on_screen_lock(count(1));
        // SAFETY: a constant of AppKit.
        post(unsafe { NSWorkspaceWillSleepNotification });
        assert_eq!([0, 1].map(|i| calls[i].load(Ordering::SeqCst)), [1, 0]);
        // SAFETY: as above.
        post(unsafe { NSWorkspaceSessionDidResignActiveNotification });
        assert_eq!([0, 1].map(|i| calls[i].load(Ordering::SeqCst)), [1, 1]);
    }

    /// The workspace center calls its observers before posting returns.
    fn post(name: &NSString) {
        let center = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: no object goes with the notification.
        unsafe { center.postNotificationName_object(name, None) };
    }

    #[test]
    fn reads_the_idle_time() {
        assert!(idle() < Duration::from_secs(60 * 60 * 24 * 365));
    }
}
