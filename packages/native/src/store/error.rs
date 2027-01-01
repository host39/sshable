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
    /// Another program replaced the store after this version was read.
    Changed,
    /// The file is older than the one last opened on this machine.
    Rollback,
    /// The last accepted store version used a different key.
    StoreKeyChanged,
    /// A previous copy was restored, but recovery could not set its new password.
    RestoredPasswordFailed,
    /// The state file needed to check for a rollback cannot be read.
    SeenUnavailable,
    /// The form's input cannot be stored; the text says why.
    Invalid(&'static str),
    /// No host, key or quick secret has the given id.
    NotFound,
    /// A host still signs in with the key.
    InUse,
    /// Removing this would leave no way, or no spare way, to unlock the store.
    LastWay,
    /// The security key has no PRF (`hmac-secret`) output to unlock with.
    NoPrf,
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
            Self::Changed => formatter.write_str(
                "The store changed on disk. In Settings, export a copy of the version you have open, then use Open Store to open the changed file.",
            ),
            Self::Rollback => formatter
                .write_str("This store file is older than the one last opened on this computer."),
            Self::StoreKeyChanged => formatter.write_str(
                "This copy uses a different store key from the one last used on this computer. If you rotated the key on another computer and trust this copy, choose Open Anyway.",
            ),
            Self::RestoredPasswordFailed => formatter.write_str(
                "The previous copy was restored, but SSHable could not set the new password. The store is locked. Try the recovery key again.",
            ),
            Self::SeenUnavailable => formatter.write_str(
                "SSHable could not read seen.json to check whether this copy is current. Choose Open Anyway only if you trust this copy.",
            ),
            Self::Invalid(reason) => formatter.write_str(reason),
            Self::NotFound => formatter.write_str("That item is no longer in the store."),
            Self::InUse => {
                formatter.write_str("A host still uses this key. Pick another key there first.")
            }
            Self::LastWay => formatter.write_str(
                "This cannot be removed: without a password the store needs a security key, and removing the password needs two of them.",
            ),
            Self::NoPrf => formatter.write_str("This security key cannot unlock a store."),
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
            VaultError::NoPrf => Self::NoPrf,
            VaultError::RecoveryTypo => {
                Self::Invalid("That is not a whole recovery key. Check it for a typing mistake.")
            }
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
