//! What a sign-in needs from the person at the security key (#35): a touch, and the PIN when the
//! key wants it. The window shows the one request that waits and answers it here.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use ssh_key::PrivateKey;
use zeroize::Zeroizing;

use crate::connect::ConnectError;
use crate::fido::{FidoError, KeyChoice, SecurityKeys};

const POLL: Duration = Duration::from_millis(100);

/// A sign-in that waits for the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// The host's id, empty for a host that is not saved yet.
    pub host: String,
    pub name: String,
    /// Why the key wants its PIN; `None` while it waits for a touch.
    pub pin: Option<String>,
    pub(crate) choices: Vec<KeyChoice>,
}

struct Pending {
    ask: Ask,
    answer: Option<Zeroizing<String>>,
    /// Ends the request when set.
    stop: Arc<AtomicBool>,
}

/// The request that waits, one at a time.
#[derive(Default)]
pub(crate) struct Asks {
    /// Held by a sign-in from before `ssh` starts, so the server's sign-in time never runs while
    /// the person is busy with another host.
    turn: Mutex<()>,
    pending: Mutex<Option<Pending>>,
    answered: Condvar,
}

impl Asks {
    pub fn turn(&self, cancel: &AtomicBool) -> Result<MutexGuard<'_, ()>, ConnectError> {
        loop {
            match self.turn.try_lock() {
                Ok(turn) => return Ok(turn),
                Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => {}
            }
            if cancel.load(Ordering::Acquire) {
                return Err(ConnectError::Cancelled);
            }
            std::thread::sleep(POLL);
        }
    }

    pub fn current(&self) -> Option<Ask> {
        self.pending().as_ref().map(|pending| pending.ask.clone())
    }

    /// Gives the PIN to the request that asks for one.
    pub fn answer(&self, pin: Zeroizing<String>) {
        if let Some(pending) = self.pending().as_mut()
            && pending.ask.pin.is_some()
        {
            pending.answer = Some(pin);
        }
        self.answered.notify_all();
    }

    pub fn choose(&self, id: String) {
        if let Some(pending) = self.pending().as_mut()
            && pending.ask.choices.iter().any(|choice| choice.id == id)
        {
            pending.answer = Some(Zeroizing::new(id));
        }
        self.answered.notify_all();
    }

    /// Ends the request that waits, and its sign-in with it.
    pub fn cancel(&self) {
        if let Some(pending) = self.pending().as_ref() {
            pending.stop.store(true, Ordering::Release);
        }
    }

    fn show(&self, ask: Ask, stop: &Arc<AtomicBool>) {
        *self.pending() = Some(Pending {
            ask,
            answer: None,
            stop: Arc::clone(stop),
        });
    }

    fn done(&self) {
        self.pending().take();
    }

    /// Waits for the PIN or device choice that the current request asks for.
    fn wait(&self, stop: &AtomicBool) -> Result<Zeroizing<String>, FidoError> {
        let mut pending = self.pending();
        loop {
            if stop.load(Ordering::Acquire) {
                return Err(FidoError::Cancelled);
            }
            if let Some(answer) = pending.as_mut().and_then(|pending| pending.answer.take()) {
                return Ok(answer);
            }
            pending = self
                .answered
                .wait_timeout(pending, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn pending(&self) -> MutexGuard<'_, Option<Pending>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A host's `sk-*` key: the handle from the store, signed for on the connected device.
pub(crate) struct Device {
    pub key: Box<PrivateKey>,
    pub keys: Arc<SecurityKeys>,
    pub asks: Arc<Asks>,
    /// The host's id and name.
    pub host: (String, String),
    /// Why the key did not sign, for the sign-in that waits for it.
    pub failure: Arc<Mutex<Option<FidoError>>>,
}

impl Device {
    /// Signs `data`, asking the person as needed. Blocks until they answered or `stop` is set.
    pub fn sign(&self, data: &[u8], stop: &Arc<AtomicBool>) -> Option<Vec<u8>> {
        let result = self.request(data, stop);
        self.asks.done();
        match result {
            Ok(signature) => Some(signature),
            Err(error) => {
                tracing::info!(reason = error.code(), "native.agent.security-key.failed");
                *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
                None
            }
        }
    }

    fn request(&self, data: &[u8], stop: &Arc<AtomicBool>) -> Result<Vec<u8>, FidoError> {
        let ask = |pin, choices| Ask {
            host: self.host.0.clone(),
            name: self.host.1.clone(),
            pin,
            choices,
        };
        let mut keys = Arc::clone(&self.keys);
        let mut pin: Option<Zeroizing<String>> = None;
        loop {
            self.asks.show(ask(None, Vec::new()), stop);
            let given = pin.as_ref().map(|pin| pin.as_str());
            match keys.sign(&self.key, data, given, stop) {
                Some(Err(error)) if error.wants_pin() => {
                    if let Some(id) = error.pin_device() {
                        keys = self.keys.for_choice(Some(id))?;
                    }
                    self.asks
                        .show(ask(Some(error.to_string()), Vec::new()), stop);
                    pin = Some(self.asks.wait(stop)?);
                }
                Some(Err(FidoError::Several | FidoError::SelectionLost)) => {
                    let choices = self.keys.choices(stop)?;
                    self.asks.show(ask(None, choices), stop);
                    let selected = self.asks.wait(stop)?;
                    keys = self.keys.for_choice(Some(selected.as_str()))?;
                    pin = None;
                }
                Some(result) => return result,
                None => return Err(FidoError::Unknown),
            }
        }
    }
}
