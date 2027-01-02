//! Why a security key did not do its part. The text is for the person and carries no secret.

use std::fmt;
use std::io;

#[derive(Debug)]
pub enum FidoError {
    /// No security key is connected.
    Missing,
    /// More than one key is connected where one has to be picked.
    Several,
    /// The selected USB device is no longer reachable through its original handle.
    SelectionLost,
    /// None of the connected keys holds the credential.
    Unknown,
    /// The key already holds a credential of this store.
    Registered,
    /// The connected key only speaks U2F, or lacks `hmac-secret`.
    Unsupported,
    /// The connected key cannot list the keys it holds.
    Unlisted,
    /// The key asks for its PIN.
    PinNeeded,
    /// An automatically matched device asks for its PIN through this offer.
    PinOn(String),
    /// The PIN is wrong; how many tries are left before the key blocks it, when the key says.
    WrongPin(Option<u8>),
    /// Three wrong PINs in a row: the key waits to be plugged in again.
    Replug,
    /// The key blocked its PIN for good; only a reset of the key helps.
    Blocked,
    /// The key has neither a PIN nor a fingerprint set up.
    NoPin,
    /// No one touched the key in time.
    Timeout,
    Cancelled,
    /// The person or the key refused.
    Denied,
    /// The key files under `/dev` may not be opened by this user.
    Access,
    /// The key answered with an error or something that makes no sense; the text says what.
    Protocol(String),
    Io(io::Error),
}

impl FidoError {
    pub(super) fn protocol(message: &str) -> Self {
        Self::Protocol(message.to_owned())
    }

    /// The meaning of a CTAP2 status byte other than success.
    pub(super) fn status(status: u8, operation: &str) -> Self {
        match status {
            0x19 => Self::Registered,
            0x27 => Self::Denied,
            0x2d => Self::Cancelled,
            0x2e => Self::Unknown,
            0x2f | 0x3a => Self::Timeout,
            0x31 => Self::WrongPin(None),
            0x32 => Self::Blocked,
            0x34 => Self::Replug,
            0x35 => Self::NoPin,
            // The key wants a PIN, or its fingerprint reader gave up and falls back to the PIN.
            0x36 | 0x3c | 0x3f => Self::PinNeeded,
            status => Self::Protocol(format!("error 0x{status:02x} while {operation}")),
        }
    }

    /// A short stable name for logs, which never carry the text.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Several => "several",
            Self::SelectionLost => "selection-lost",
            Self::Unknown => "unknown",
            Self::Registered => "registered",
            Self::Unsupported => "unsupported",
            Self::Unlisted => "unlisted",
            Self::PinNeeded | Self::PinOn(_) => "pin-needed",
            Self::WrongPin(_) => "wrong-pin",
            Self::Replug => "replug",
            Self::Blocked => "blocked",
            Self::NoPin => "no-pin",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Access => "access",
            Self::Protocol(_) => "protocol",
            Self::Io(_) => "io",
        }
    }

    pub(crate) fn pin_device(&self) -> Option<&str> {
        match self {
            Self::PinOn(id) => Some(id),
            _ => None,
        }
    }

    /// Whether the window should ask for the PIN and try again.
    pub fn wants_pin(&self) -> bool {
        matches!(self, Self::PinNeeded | Self::PinOn(_) | Self::WrongPin(_))
    }
}

impl fmt::Display for FidoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => formatter.write_str("No security key is connected. Plug it in and try again."),
            Self::Several => formatter.write_str("Choose a connected security key."),
            Self::SelectionLost => formatter.write_str(
                "The selected security key disconnected. Choose a connected key again.",
            ),
            Self::Unknown => formatter.write_str("The connected security key is not registered here."),
            Self::Registered => formatter.write_str("This security key is already registered."),
            Self::Unsupported => formatter.write_str(
                "This security key cannot be used: it needs FIDO2 with the hmac-secret extension.",
            ),
            Self::Unlisted => formatter.write_str(
                "This security key cannot list its SSH keys. Import the id_*_sk file instead.",
            ),
            Self::PinNeeded | Self::PinOn(_) => formatter.write_str("Enter the security key's PIN."),
            Self::WrongPin(Some(left)) => write!(
                formatter,
                "That is not the security key's PIN. Tries left before the key blocks it: {left}."
            ),
            Self::WrongPin(None) => formatter.write_str("That is not the security key's PIN."),
            Self::Replug => formatter.write_str(
                "Too many wrong PINs. Unplug the security key, plug it in again and check the PIN.",
            ),
            Self::Blocked => formatter.write_str(
                "The security key blocked its PIN after too many wrong tries. It has to be reset, which erases it.",
            ),
            Self::NoPin => formatter.write_str(
                "This security key has no PIN. Set one first, for example with \"fido2-token -S\" or in Chromium's security key settings.",
            ),
            Self::Timeout => formatter.write_str("The security key was not touched in time."),
            Self::Cancelled => formatter.write_str("The security key request was cancelled."),
            Self::Denied => formatter.write_str("The security key refused the request."),
            Self::Access => formatter.write_str(
                "SSHable may not use the connected security key. Its udev rule is missing: install libfido2 (libfido2-1) and plug the key in again.",
            ),
            Self::Protocol(message) => {
                write!(formatter, "The security key did not answer properly: {message}.")
            }
            Self::Io(error) => write!(formatter, "The security key cannot be reached: {error}."),
        }
    }
}

impl std::error::Error for FidoError {}

impl From<io::Error> for FidoError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::NotConnected {
            return Self::SelectionLost;
        }
        Self::Io(error)
    }
}
