//! The store file on disk (ADR-002): its JSON layout, the lock that keeps one writer, and writes
//! that never leave half a file.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rsauth::vault::{Header, VAULT_SCHEME};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};

use crate::store::error::StoreError;

/// The file layout this version reads and writes.
pub const FORMAT: &str = "sshable/store/v1";

/// The whole file. Nothing in it names a host, address, user or key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoreFile {
    pub format: String,
    /// 16 random bytes, base64url: tells copies of one store from other stores.
    pub store: String,
    pub vault: Header,
    /// The sealed, padded body, base64url.
    pub body: String,
}

impl StoreFile {
    /// Reads a file and refuses any other format or vault scheme before going further.
    pub fn parse(bytes: &[u8]) -> Result<Self, StoreError> {
        let file: Self = serde_json::from_slice(bytes).map_err(|_| StoreError::Format)?;
        if file.format != FORMAT || file.vault.scheme != VAULT_SCHEME {
            return Err(StoreError::Format);
        }
        Ok(file)
    }
}

/// `path` with `suffix` appended to its file name (`store.sshable` to `store.sshable.lock`).
pub(crate) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().map(OsString::from).unwrap_or_default();
    name.push(suffix);
    path.with_file_name(name)
}

/// The exclusive lock held while the store is open. It sits on a file beside the store, because
/// every save renames a new file over the store itself.
#[derive(Debug)]
pub(crate) struct Lock(#[expect(dead_code, reason = "held for its lock")] File);

impl Lock {
    pub fn take(store: &Path) -> Result<Self, StoreError> {
        if let Some(directory) = store.parent() {
            private_directory(directory)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(sibling(store, ".lock"))?;
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Self(file)),
            Err(rustix::io::Errno::WOULDBLOCK) => Err(StoreError::Busy),
            Err(error) => Err(StoreError::Io(error.into())),
        }
    }
}

/// Creates `directory` and its parents, new ones readable only by the person (`0700`).
fn private_directory(directory: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
}

/// Writes `bytes` to a new `0600` file beside `path`, syncs it, renames it over `path` and syncs
/// the directory: a crash leaves the old file or the new one, never half of either.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_checked(path, bytes, || Ok(()))
}

/// Runs `check` after the new bytes are durable and just before replacing `path`.
pub(crate) fn write_atomic_checked<E: From<io::Error>>(
    path: &Path,
    bytes: &[u8],
    check: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("the path has no folder"))?;
    private_directory(directory)?;
    let temporary = sibling(path, ".new");
    // Left by a crash between create and rename; the caller holds the lock.
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if let Err(error) = check() {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::rename(&temporary, path)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}
