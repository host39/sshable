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
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::fido::channel::Channel;
use crate::fido::client::{Client, Listed, Party, Request, Signed};

/// The size of a FIDO HID report without its report number.
pub const REPORT: usize = 64;
/// How often a waiting ceremony looks whether it was cancelled.
const POLL: Duration = Duration::from_millis(100);

/// One connected security key: 64-byte reports in and out.
pub trait Reports: Send {
    fn send(&mut self, report: &[u8; REPORT]) -> io::Result<()>;

    /// The next report, or `None` when none came within `timeout`.
    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT]>>;
}

/// Finds the connected security keys: [`Hid`] in the app, a software key in tests.
pub trait Finder: Send + Sync {
    fn find(&self) -> Result<Vec<Box<dyn Reports>>, FidoError>;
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
    turn: Mutex<()>,
}

impl SecurityKeys {
    pub fn new(finder: Box<dyn Finder>) -> Self {
        Self {
            finder,
            turn: Mutex::new(()),
        }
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
        let mut clients = self.clients(cancel)?;
        let mut client = clients.pop().ok_or(FidoError::Missing)?;
        if !clients.is_empty() {
            return Err(FidoError::Several);
        }
        client.create(party, existing, pin)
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
        for client in &mut clients {
            if ambiguous && client.always_verifies() {
                return Err(FidoError::Several);
            }
            if let Some(output) = client.evaluate(rp_id, wanted, pin)? {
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
        for client in &mut clients {
            if ambiguous && client.always_verifies() {
                return Err(FidoError::Several);
            }
            if let Some(signed) = client.sign(request, false)? {
                return Ok(signed);
            }
        }
        if request.verify {
            // A key may hide the credential until the person is verified. Which key that is cannot
            // be told, and the PIN must not count as a wrong try on another one.
            let [client] = clients.as_mut_slice() else {
                return Err(FidoError::Several);
            };
            if let Some(signed) = client.sign(request, true)? {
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
        let mut clients = self.clients(cancel)?;
        let mut client = clients.pop().ok_or(FidoError::Missing)?;
        if !clients.is_empty() {
            return Err(FidoError::Several);
        }
        client.list(prefix, pin)
    }

    /// Opens every connected CTAP2 key. Keys that ask for the PIN before saying what they hold
    /// come last, so a PIN meant for another key is not tried on them first.
    fn clients<'a>(&self, cancel: &'a AtomicBool) -> Result<Vec<Client<'a>>, FidoError> {
        let devices = self.finder.find()?;
        if devices.is_empty() {
            return Err(FidoError::Missing);
        }
        let mut clients = Vec::new();
        for reports in devices {
            if let Some(channel) = Channel::open(reports, cancel)? {
                clients.push(Client::new(channel)?);
            }
        }
        if clients.is_empty() {
            return Err(FidoError::Unsupported);
        }
        clients.sort_by_key(Client::always_verifies);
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
fn ambiguous(clients: &[Client<'_>]) -> bool {
    let asking = clients.iter().filter(|client| client.always_verifies());
    asking.count() > 1
}

#[cfg(test)]
mod tests;
