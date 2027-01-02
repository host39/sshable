//! USB security keys on Linux through `hidraw`. A key is found by the FIDO usage page in its
//! report descriptor, read from sysfs, so nothing but FIDO devices is ever opened. systemd's udev
//! rules give the logged-in user access to them.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::fido::error::FidoError;
use crate::fido::hid::USAGE_PAGE;
use crate::fido::{Finder, REPORT, Reports};

/// The FIDO devices the kernel lists.
pub struct Hid {
    /// `/sys/class/hidraw`, one folder per device.
    class: PathBuf,
    /// `/dev`, where the nodes of the same names are.
    nodes: PathBuf,
}

impl Default for Hid {
    fn default() -> Self {
        Self {
            class: PathBuf::from("/sys/class/hidraw"),
            nodes: PathBuf::from("/dev"),
        }
    }
}

impl Hid {
    /// The device nodes of the connected FIDO keys, in name order.
    fn nodes(&self) -> io::Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(&self.class) {
            Ok(entries) => entries,
            // No HID device was ever connected.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut nodes = Vec::new();
        for entry in entries {
            let entry = entry?;
            // A device can vanish between listing and reading.
            if fs::read(entry.path().join("device/report_descriptor"))
                .is_ok_and(|descriptor| is_fido(&descriptor))
            {
                nodes.push(self.nodes.join(entry.file_name()));
            }
        }
        nodes.sort();
        Ok(nodes)
    }
}

impl Finder for Hid {
    fn find(&self) -> Result<Vec<Box<dyn Reports>>, FidoError> {
        let mut found: Vec<Box<dyn Reports>> = Vec::new();
        let mut refused = None;
        for node in self.nodes()? {
            match Node::open(&node) {
                Ok(file) => {
                    let label = node
                        .file_name()
                        .and_then(|name| {
                            fs::read_to_string(self.class.join(name).join("device/uevent")).ok()
                        })
                        .and_then(|data| {
                            data.lines()
                                .find_map(|line| line.strip_prefix("HID_NAME="))
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| "Security key".to_owned());
                    found.push(Box::new(Node(file, label)));
                }
                Err(error) => {
                    tracing::warn!(error = %error, "native.fido.device.open-failed");
                    refused = Some(error);
                }
            }
        }
        match refused {
            Some(error) if found.is_empty() => {
                Err(if error.kind() == io::ErrorKind::PermissionDenied {
                    FidoError::Access
                } else {
                    error.into()
                })
            }
            _ => Ok(found),
        }
    }
}

struct Node(File, String);

impl Node {
    fn open(path: &Path) -> io::Result<File> {
        OpenOptions::new().read(true).write(true).open(path)
    }
}

impl Reports for Node {
    fn label(&self) -> &str {
        &self.1
    }

    fn send(&mut self, report: &[u8; REPORT]) -> io::Result<()> {
        // The kernel wants the report number first; FIDO devices use none, which is 0.
        let mut numbered = [0u8; REPORT + 1];
        numbered[1..].copy_from_slice(report);
        self.0.write_all(&numbered)
    }

    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT]>> {
        let timeout = Timespec::try_from(timeout).map_err(io::Error::other)?;
        let mut waiting = [PollFd::new(&self.0, PollFlags::IN)];
        match poll(&mut waiting, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => return Ok(None),
            Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
        let mut report = [0u8; REPORT];
        self.0.read_exact(&mut report)?;
        Ok(Some(report))
    }
}

/// Whether a HID report descriptor declares the FIDO usage page (HID 1.11, section 6.2.2: short
/// items carry their size in the low two bits; `0xfe` starts a long item).
fn is_fido(descriptor: &[u8]) -> bool {
    const USAGE_PAGE_ITEM: u8 = 0x04;
    let mut rest = descriptor;
    while let [prefix, tail @ ..] = rest {
        let size = match (prefix, tail) {
            (0xfe, [size, ..]) => usize::from(*size) + 2,
            (prefix, _) => [0, 1, 2, 4][usize::from(prefix & 0x03)],
        };
        let Some((data, next)) = tail.split_at_checked(size) else {
            return false;
        };
        if prefix & 0xfc == USAGE_PAGE_ITEM {
            let page = data
                .iter()
                .rev()
                .fold(0, |page, byte| page << 8 | u32::from(*byte));
            if page == USAGE_PAGE {
                return true;
            }
        }
        rest = next;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A YubiKey's FIDO interface.
    const KEY: [u8; 34] = [
        0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75,
        0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95,
        0x40, 0x91, 0x02, 0xc0,
    ];

    #[test]
    fn knows_fido_devices_by_their_usage_page() {
        assert!(is_fido(&KEY));
        // A keyboard, a cut-off item, and the page's bytes inside another item's data.
        assert!(!is_fido(&[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0xc0]));
        assert!(!is_fido(&[0x06, 0xd0]));
        assert!(!is_fido(&[0x27, 0x06, 0xd0, 0xf1, 0x00]));
        assert!(!is_fido(&[]));
    }

    #[test]
    fn lists_only_fido_nodes() {
        let root = std::env::temp_dir().join(format!("sshable-hid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (name, descriptor) in [
            ("hidraw0", [0x05, 0x01].as_slice()),
            ("hidraw1", KEY.as_slice()),
        ] {
            let device = root.join(name).join("device");
            fs::create_dir_all(&device).expect("folder");
            fs::write(device.join("report_descriptor"), descriptor).expect("descriptor");
        }
        let hid = Hid {
            class: root.clone(),
            nodes: PathBuf::from("/nowhere"),
        };
        assert_eq!(
            hid.nodes().expect("listed"),
            [PathBuf::from("/nowhere/hidraw1")]
        );
        assert!(matches!(hid.find(), Err(FidoError::Io(_))));
        let _ = fs::remove_dir_all(&root);

        assert!(hid.find().expect("no devices").is_empty());
    }
}
