//! USB security keys on macOS through `hidapi`, which asks IOKit. Only devices with the FIDO usage
//! page are opened, and shared, so the system's own passkey service keeps working.

use std::io;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

use hidapi::{HidApi, HidDevice, HidError};

use crate::fido::error::FidoError;
use crate::fido::hid::USAGE_PAGE;
use crate::fido::{Finder, REPORT, Reports};

type Found = Result<Vec<Box<dyn Reports>>, FidoError>;

/// The connected FIDO devices. IOKit reports plugged and unplugged devices to the thread that
/// asked first, so one thread does every search for the life of the app.
pub struct Hid(Sender<Sender<Found>>);

impl Default for Hid {
    fn default() -> Self {
        let (ask, asked) = channel::<Sender<Found>>();
        let started = std::thread::Builder::new()
            .name("sshable-hid".to_owned())
            .spawn(move || {
                for answer in asked {
                    let _ = answer.send(search());
                }
            });
        if let Err(error) = started {
            // Every search then says that the keys cannot be reached.
            tracing::warn!(error = %error, "native.fido.search.thread-failed");
        }
        Self(ask)
    }
}

impl Finder for Hid {
    fn find(&self) -> Found {
        let gone = || io::Error::other("the search for security keys stopped");
        let (answer, answered) = channel();
        self.0.send(answer).map_err(|_| gone())?;
        answered.recv().map_err(|_| gone())?
    }
}

fn search() -> Found {
    let api = HidApi::new().map_err(failed)?;
    let mut found: Vec<Box<dyn Reports>> = Vec::new();
    let mut refused = None;
    for device in api
        .device_list()
        .filter(|device| u32::from(device.usage_page()) == USAGE_PAGE)
    {
        match device.open_device(&api) {
            Ok(opened) => found.push(Box::new(Device(
                opened,
                device.product_string().unwrap_or("Security key").to_owned(),
            ))),
            Err(error) => {
                tracing::warn!(error = %error, "native.fido.device.open-failed");
                refused = Some(error);
            }
        }
    }
    match refused {
        Some(error) if found.is_empty() => Err(failed(error).into()),
        _ => Ok(found),
    }
}

struct Device(HidDevice, String);

impl Reports for Device {
    fn label(&self) -> &str {
        &self.1
    }

    fn send(&mut self, report: &[u8; REPORT]) -> io::Result<()> {
        // The report number comes first; FIDO devices use none, which is 0.
        let mut numbered = [0u8; REPORT + 1];
        numbered[1..].copy_from_slice(report);
        self.0.write(&numbered).map(drop).map_err(failed)
    }

    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT]>> {
        let timeout = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        let mut report = [0u8; REPORT];
        match self.0.read_timeout(&mut report, timeout).map_err(failed)? {
            0 => Ok(None),
            REPORT => Ok(Some(report)),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

fn failed(error: HidError) -> io::Error {
    io::Error::other(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_from_any_thread() {
        let hid = Hid::default();
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| assert!(hid.find().is_ok()));
            }
        });
    }
}
