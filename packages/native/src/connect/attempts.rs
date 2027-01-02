//! Tracks sign-ins that can hold store secrets until their subprocess and helpers have exited.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::connect::ConnectError;

#[derive(Default)]
pub(super) struct Attempts {
    state: Mutex<State>,
    finished: Condvar,
}

#[derive(Default)]
struct State {
    admission: Admission,
    active: Vec<Arc<AtomicBool>>,
}

#[derive(Default)]
enum Admission {
    #[default]
    Open,
    Paused,
    Closed,
}

/// Held across reading a login, using its secrets and cleaning up the sign-in.
pub(crate) struct Attempt<'a> {
    attempts: &'a Attempts,
    cancel: Arc<AtomicBool>,
}

impl Attempts {
    pub(super) fn begin(&self, cancel: &Arc<AtomicBool>) -> Result<Attempt<'_>, ConnectError> {
        self.track(cancel, false)
    }

    /// The explicit security key unlock can begin while SSH sign-in is paused.
    pub(super) fn key_request(
        &self,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Attempt<'_>, ConnectError> {
        self.track(cancel, true)
    }

    fn track(
        &self,
        cancel: &Arc<AtomicBool>,
        while_locked: bool,
    ) -> Result<Attempt<'_>, ConnectError> {
        let mut state = self.state();
        match state.admission {
            Admission::Paused if !while_locked => return Err(ConnectError::Locked),
            Admission::Closed => return Err(ConnectError::Cancelled),
            Admission::Paused | Admission::Open => {}
        }
        if cancel.load(Ordering::Acquire) {
            return Err(ConnectError::Cancelled);
        }
        state.active.push(Arc::clone(cancel));
        Ok(Attempt {
            attempts: self,
            cancel: Arc::clone(cancel),
        })
    }

    pub(super) fn pause(&self) {
        let mut state = self.state();
        if matches!(state.admission, Admission::Open) {
            state.admission = Admission::Paused;
        }
        state.cancel();
    }

    pub(super) fn resume(&self) {
        let mut state = self.state();
        if matches!(state.admission, Admission::Paused) {
            state.admission = Admission::Open;
        }
    }

    pub(super) fn close(&self) {
        let mut state = self.state();
        state.admission = Admission::Closed;
        state.cancel();
    }

    pub(super) fn wait_for_cancelled(&self, timeout: Duration) -> bool {
        let (state, _) = self
            .finished
            .wait_timeout_while(self.state(), timeout, |state| state.has_cancelled())
            .unwrap_or_else(PoisonError::into_inner);
        !state.has_cancelled()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn has_cancelled(&self) -> bool {
        self.active
            .iter()
            .any(|cancel| cancel.load(Ordering::Acquire))
    }

    fn cancel(&self) {
        for cancel in &self.active {
            cancel.store(true, Ordering::Release);
        }
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.attempts
            .state()
            .active
            .retain(|cancel| !Arc::ptr_eq(cancel, &self.cancel));
        self.attempts.finished.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use crate::connect::ConnectError;
    use crate::connect::attempts::Attempts;

    #[test]
    fn pauses_admission_until_resumed_and_cancels_active_attempts() {
        let attempts = Attempts::default();
        let cancel = Arc::new(AtomicBool::new(false));
        let active = attempts.begin(&cancel).expect("attempt admitted");
        attempts.pause();
        assert!(cancel.load(Ordering::Acquire));
        assert!(!attempts.wait_for_cancelled(Duration::ZERO));

        let next = Arc::new(AtomicBool::new(false));
        assert!(matches!(attempts.begin(&next), Err(ConnectError::Locked)));
        drop(active);
        assert!(attempts.wait_for_cancelled(Duration::ZERO));
        let key_cancel = Arc::new(AtomicBool::new(false));
        let key_request = attempts
            .key_request(&key_cancel)
            .expect("unlock request admitted");
        attempts.pause();
        assert!(key_cancel.load(Ordering::Acquire));
        drop(key_request);
        assert!(attempts.wait_for_cancelled(Duration::ZERO));
        attempts.resume();
        let active = attempts
            .begin(&next)
            .expect("attempt admitted after unlock");

        attempts.close();
        assert!(next.load(Ordering::Acquire));
        attempts.resume();
        drop(active);
        assert!(matches!(
            attempts.begin(&next),
            Err(ConnectError::Cancelled)
        ));
    }
}
