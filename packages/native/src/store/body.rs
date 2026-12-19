//! The decrypted store body (ADR-002): one JSON document, padded with zeros to a size class so the
//! file reveals only a coarse size. Wiped from memory when dropped. Host fields grow in #16.

use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::store::error::StoreError;

/// The smallest padded body: 64 KiB.
pub const MIN_SIZE: usize = 64 * 1024;

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Body {
    #[serde(default)]
    pub hosts: Vec<Host>,
}

/// A host as #16 will grow it. Private: never logged (`structured-logging`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Host {
    pub name: String,
    pub address: String,
    pub user: String,
}

impl fmt::Debug for Body {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Body")
            .field("hosts", &self.hosts.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Host").finish_non_exhaustive()
    }
}

/// Counts the bytes a value serializes to, so the padded buffer is allocated once and no
/// reallocation leaves an unwiped copy behind.
struct Counter(usize);

impl io::Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The padded size of a body of `length` bytes: the next power of two, at least [`MIN_SIZE`].
pub fn size_class(length: usize) -> usize {
    length.next_power_of_two().max(MIN_SIZE)
}

impl Body {
    /// The JSON document followed by zeros up to its size class.
    pub(crate) fn pad(&self) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let mut counter = Counter(0);
        serde_json::to_writer(&mut counter, self).map_err(io::Error::other)?;
        let size = size_class(counter.0);
        let mut plain = Zeroizing::new(Vec::with_capacity(size));
        serde_json::to_writer(&mut *plain, self).map_err(io::Error::other)?;
        plain.resize(size, 0);
        Ok(plain)
    }

    /// Reads what [`Body::pad`] wrote. JSON never ends in a zero byte, so the padding is
    /// everything after the last other byte.
    pub(crate) fn unpad(plain: &[u8]) -> Result<Self, StoreError> {
        let end = plain
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |last| last + 1);
        serde_json::from_slice(&plain[..end]).map_err(|_| StoreError::Format)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_to_a_size_class_and_reads_back() {
        let body = Body {
            hosts: vec![Host {
                name: "nas".to_owned(),
                address: "192.0.2.10".to_owned(),
                user: "admin".to_owned(),
            }],
        };
        let plain = body.pad().expect("padded");
        assert_eq!(plain.len(), MIN_SIZE);
        assert_eq!(Body::unpad(&plain).expect("read"), body);
        assert_eq!(format!("{body:?}"), "Body { hosts: 1, .. }");
    }

    #[test]
    fn size_classes_are_powers_of_two() {
        assert_eq!(size_class(10), MIN_SIZE);
        assert_eq!(size_class(MIN_SIZE + 1), 2 * MIN_SIZE);
        assert_eq!(size_class(3 * MIN_SIZE), 4 * MIN_SIZE);
    }

    #[test]
    fn an_empty_body_is_still_a_document() {
        let plain = Body::default().pad().expect("padded");
        assert_eq!(Body::unpad(&plain).expect("read"), Body::default());
        assert!(Body::unpad(&[0; 16]).is_err());
    }
}
