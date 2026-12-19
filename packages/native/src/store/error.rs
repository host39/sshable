//! Why the store cannot be created, opened, unlocked or saved. The text is for the person and
//! never carries a secret, a host or a path's contents.

use std::fmt;
use std::io;
use std::path::PathBuf;

use rsauth::vault::VaultError;

#[derive(Debug)]
pub enum StoreError {
    /// A store already exists where a new one would be created.
    Exists(PathBuf),
    /// Another SSHable holds the store's lock.
    Busy,
    /// The file is not a store this version reads.
    Format,
    /// The new password is shorter than the minimum, in characters.
    WeakPassword(usize),
    /// The password does not open the store. Says nothing about which part was wrong.
    WrongPassword,
    /// The operation needs the unlocked store.
    Locked,
    /// The file does not authenticate: damaged, or changed without the key.
    Damaged,
    /// The file is older than the one last opened on this machine.
    Rollback,
    Io(io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exists(path) => {
                write!(formatter, "A store already exists at {}.", path.display())
            }
            Self::Busy => formatter.write_str("The store is already open in another SSHable."),
            Self::Format => formatter
                .write_str("This file is not an SSHable store, or a newer SSHable made it."),
            Self::WeakPassword(minimum) => write!(
                formatter,
                "The password must have at least {minimum} characters."
            ),
            Self::WrongPassword => formatter.write_str("That password does not unlock the store."),
            Self::Locked => formatter.write_str("The store is locked."),
            Self::Damaged => {
                formatter.write_str("The store file is damaged or was changed outside SSHable.")
            }
            Self::Rollback => formatter
                .write_str("This store file is older than the one last opened on this computer."),
            Self::Io(error) => write!(formatter, "The store file cannot be used: {error}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<VaultError> for StoreError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::WrongSecret => Self::WrongPassword,
            VaultError::WeakPassphrase(minimum) => Self::WeakPassword(minimum),
            VaultError::Rollback => Self::Rollback,
            VaultError::UnknownVaultScheme(_)
            | VaultError::UnknownScheme(_)
            | VaultError::UnknownAlgorithm(_) => Self::Format,
            error => {
                tracing::warn!(error = %error, "native.store.vault.failed");
                Self::Damaged
            }
        }
    }
}
