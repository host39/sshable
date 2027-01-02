//! FIDO2 security keys (#15, ADR-003): SSHable talks CTAP2 to the USB keys itself, since
//! WebKitGTK has no WebAuthn. [`SecurityKeys`] runs one ceremony at a time on the connected keys;
//! `vault.rs` puts it behind RSAuth's `Authenticator`, so the store's slots are the ones a browser
//! would make.

mod cbor;
mod channel;
mod client;
mod error;
mod hid;
mod pin;
#[cfg(any(test, feature = "testing"))]
mod software;
mod ssh;
mod vault;

pub use crate::fido::error::FidoError;
pub use crate::fido::hid::Hid;
#[cfg(any(test, feature = "testing"))]
pub use crate::fido::software::{SoftwareKey, SoftwareKeys};
pub(crate) use crate::fido::ssh::Resident;
pub(crate) use crate::fido::vault::{RP_ID, StoreKey, setup};

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::fido::channel::Channel;
use crate::fido::client::{Client, Listed, Party, Request, Signed};
use crate::store::item_id;

/// The size of a FIDO HID report without its report number.
pub const REPORT: usize = 64;
/// How often a waiting ceremony looks whether it was cancelled.
const POLL: Duration = Duration::from_millis(100);

/// One connected security key: 64-byte reports in and out.
pub trait Reports: Send {
    fn label(&self) -> &str {
        "Security key"
    }

    fn send(&mut self, report: &[u8; REPORT]) -> io::Result<()>;

    /// The next report, or `None` when none came within `timeout`.
    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT]>>;
}

/// Finds the connected security keys: [`Hid`] in the app, a software key in tests.
pub trait Finder: Send + Sync {
    fn find(&self) -> Result<Vec<Box<dyn Reports>>, FidoError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct KeyChoice {
    pub id: String,
    pub label: String,
}

/// Keeps the same open device through selection and any PIN retry. Replugging does
/// not transfer an existing choice to the new device at the same path.
#[derive(Clone)]
struct HeldKey(Arc<Mutex<Box<dyn Reports>>>);

impl Reports for HeldKey {
    fn send(&mut self, report: &[u8; REPORT]) -> io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(report)
            .map_err(|_| io::ErrorKind::NotConnected.into())
    }

    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT]>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .receive(timeout)
            .map_err(|_| io::ErrorKind::NotConnected.into())
    }
}

impl Finder for HeldKey {
    fn find(&self) -> Result<Vec<Box<dyn Reports>>, FidoError> {
        Ok(vec![Box::new(self.clone())])
    }
}

struct Candidate<'a> {
    client: Client<'a>,
    handle: HeldKey,
}

impl<'a> Candidate<'a> {
    fn open(reports: Box<dyn Reports>, cancel: &'a AtomicBool) -> Result<Option<Self>, FidoError> {
        let handle = HeldKey(Arc::new(Mutex::new(reports)));
        Channel::open(Box::new(handle.clone()), cancel)?
            .map(|channel| Client::new(channel).map(|client| Self { client, handle }))
            .transpose()
    }
}

#[derive(Default)]
struct Choices {
    listed: Vec<(String, HeldKey)>,
    prompted: Option<(String, HeldKey)>,
}

/// A credential to look for, and the `hmac-secret` salt to evaluate on it.
pub(crate) struct Wanted {
    pub credential: Vec<u8>,
    pub salt: [u8; 32],
}

/// The credential that answered and its `hmac-secret` output.
pub(crate) type Evaluated = (Vec<u8>, Zeroizing<[u8; 32]>);

/// The connected security keys, used by one ceremony at a time.
pub struct SecurityKeys {
    finder: Box<dyn Finder>,
    turn: Arc<Mutex<()>>,
    choices: Mutex<Choices>,
    pinned: bool,
}

impl SecurityKeys {
    pub fn new(finder: Box<dyn Finder>) -> Self {
        Self {
            finder,
            turn: Arc::default(),
            choices: Mutex::default(),
            pinned: false,
        }
    }

    pub(crate) fn choices(&self, cancel: &AtomicBool) -> Result<Vec<KeyChoice>, FidoError> {
        let _turn = self.turn(cancel)?;
        let devices = self.finder.find()?;
        let mut choices = self.choices.lock().unwrap_or_else(PoisonError::into_inner);
        if cancel.load(Ordering::Acquire) {
            return Err(FidoError::Cancelled);
        }
        *choices = Choices::default();
        if devices.is_empty() {
            return Err(FidoError::Missing);
        }
        Ok(devices
            .into_iter()
            .enumerate()
            .map(|(index, reports)| {
                let id = item_id();
                let label = format!("{} · {}", reports.label(), index + 1);
                choices
                    .listed
                    .push((id.clone(), HeldKey(Arc::new(Mutex::new(reports)))));
                KeyChoice { id, label }
            })
            .collect())
    }

    pub(crate) fn clear_choices(&self) {
        *self.choices.lock().unwrap_or_else(PoisonError::into_inner) = Choices::default();
    }

    pub(crate) fn for_choice(self: &Arc<Self>, id: Option<&str>) -> Result<Arc<Self>, FidoError> {
        let Some(id) = id else {
            return Ok(Arc::clone(self));
        };
        let choices = self.choices.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, reports) = choices
            .listed
            .iter()
            .chain(&choices.prompted)
            .find(|(choice, _)| choice == id)
            .ok_or(FidoError::SelectionLost)?;
        Ok(Arc::new(Self {
            finder: Box::new(reports.clone()),
            turn: Arc::clone(&self.turn),
            choices: Mutex::default(),
            pinned: true,
        }))
    }

    /// Binds an automatic PIN prompt to the same open device that asked for it.
    fn bind_pin<T>(
        &self,
        result: Result<T, FidoError>,
        handle: &HeldKey,
        cancel: &AtomicBool,
    ) -> Result<T, FidoError> {
        if self.pinned || !matches!(result, Err(FidoError::PinNeeded)) {
            return result;
        }
        let mut choices = self.choices.lock().unwrap_or_else(PoisonError::into_inner);
        if cancel.load(Ordering::Acquire) {
            return Err(FidoError::Cancelled);
        }
        let id = item_id();
        choices.prompted = Some((id.clone(), handle.clone()));
        Err(FidoError::PinOn(id))
    }

    /// Makes a credential with `hmac-secret` for `party` on the one connected key, and returns its
    /// id. Refuses a key that already holds one of `existing`.
    pub(crate) fn create(
        &self,
        party: &Party<'_>,
        existing: &[Vec<u8>],
        pin: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, FidoError> {
        let _turn = self.turn(cancel)?;
        let mut choice = self.single_client(cancel)?;
        let result = choice.client.create(party, existing, pin);
        self.bind_pin(result, &choice.handle, cancel)
    }

    /// Evaluates `hmac-secret` for whichever of `wanted` a connected key holds, with user
    /// verification. Returns the credential's id and the output.
    pub(crate) fn evaluate(
        &self,
        rp_id: &str,
        wanted: &[Wanted],
        pin: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Evaluated, FidoError> {
        let _turn = self.turn(cancel)?;
        let mut clients = self.clients(cancel)?;
        let ambiguous = ambiguous(&clients);
        for choice in &mut clients {
            if ambiguous && choice.client.always_verifies() {
                return Err(FidoError::Several);
            }
            let result = choice.client.evaluate(rp_id, wanted, pin);
            if let Some(output) = self.bind_pin(result, &choice.handle, cancel)? {
                return Ok(output);
            }
        }
        Err(FidoError::Unknown)
    }

    /// Signs on the connected key that holds the request's credential.
    fn assert(&self, request: &Request<'_>, cancel: &AtomicBool) -> Result<Signed, FidoError> {
        let _turn = self.turn(cancel)?;
        let mut clients = self.clients(cancel)?;
        let ambiguous = ambiguous(&clients);
        for choice in &mut clients {
            if ambiguous && choice.client.always_verifies() {
                return Err(FidoError::Several);
            }
            let result = choice.client.sign(request, false);
            if let Some(signed) = self.bind_pin(result, &choice.handle, cancel)? {
                return Ok(signed);
            }
        }
        if request.verify {
            // A key may hide the credential until the person is verified. Which key that is cannot
            // be told, and the PIN must not count as a wrong try on another one.
            let [choice] = clients.as_mut_slice() else {
                return Err(FidoError::Several);
            };
            let result = choice.client.sign(request, true);
            if let Some(signed) = self.bind_pin(result, &choice.handle, cancel)? {
                return Ok(signed);
            }
        }
        Err(FidoError::Unknown)
    }

    /// The resident credentials on the one connected key whose relying party starts with `prefix`.
    fn list(
        &self,
        prefix: &str,
        pin: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Vec<Listed>, FidoError> {
        let _turn = self.turn(cancel)?;
        let mut choice = self.single_client(cancel)?;
        let result = choice.client.list(prefix, pin);
        self.bind_pin(result, &choice.handle, cancel)
    }

    /// Chooses a device before sending any CTAP request when the action has no credential to match.
    fn single_client<'a>(&self, cancel: &'a AtomicBool) -> Result<Candidate<'a>, FidoError> {
        let mut devices = self.finder.find()?;
        if devices.len() > 1 {
            return Err(FidoError::Several);
        }
        let reports = devices.pop().ok_or(FidoError::Missing)?;
        Candidate::open(reports, cancel)?.ok_or(FidoError::Unsupported)
    }

    /// Opens every connected CTAP2 key. Keys that ask for the PIN before saying what they hold
    /// come last, so a PIN meant for another key is not tried on them first.
    fn clients<'a>(&self, cancel: &'a AtomicBool) -> Result<Vec<Candidate<'a>>, FidoError> {
        let devices = self.finder.find()?;
        if devices.is_empty() {
            return Err(FidoError::Missing);
        }
        let mut clients = Vec::new();
        for reports in devices {
            if let Some(choice) = Candidate::open(reports, cancel)? {
                clients.push(choice);
            }
        }
        if clients.is_empty() {
            return Err(FidoError::Unsupported);
        }
        clients.sort_by_key(|choice| choice.client.always_verifies());
        Ok(clients)
    }

    /// Waits for a ceremony that runs already: two at once would disturb each other's key.
    fn turn(&self, cancel: &AtomicBool) -> Result<MutexGuard<'_, ()>, FidoError> {
        loop {
            match self.turn.try_lock() {
                Ok(turn) => return Ok(turn),
                Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => {}
            }
            if cancel.load(Ordering::Acquire) {
                return Err(FidoError::Cancelled);
            }
            std::thread::sleep(POLL);
        }
    }
}

/// Whether more than one key asks for the PIN before it says what it holds. Which one the PIN is
/// for cannot be told, and a wrong one costs the other key a try.
fn ambiguous(clients: &[Candidate<'_>]) -> bool {
    let asking = clients
        .iter()
        .filter(|choice| choice.client.always_verifies());
    asking.count() > 1
}

#[cfg(test)]
mod tests;
