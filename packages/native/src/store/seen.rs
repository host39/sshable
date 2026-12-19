//! The highest epoch this machine saw of each store (ADR-002), for the rollback check:
//! `$XDG_STATE_HOME/sshable/seen.json`. Not secret: store ids and numbers only.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::store::file::write_atomic;

#[derive(Clone, Debug)]
pub struct Seen {
    path: PathBuf,
}

impl Seen {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `$XDG_STATE_HOME/sshable/seen.json`, or `~/.local/state/sshable/seen.json`.
    pub fn path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })?;
        Some(base.join("sshable/seen.json"))
    }

    fn load(&self) -> io::Result<BTreeMap<String, i64>> {
        read(&self.path)
    }

    /// The highest epoch seen of `store`, or `None` on its first open here.
    pub fn get(&self, store: &str) -> io::Result<Option<i64>> {
        Ok(self.load()?.get(store).copied())
    }

    /// Remembers `epoch` of `store` unless a higher one is already remembered.
    pub fn record(&self, store: &str, epoch: i64) -> io::Result<()> {
        let mut epochs = self.load()?;
        let entry = epochs.entry(store.to_owned()).or_insert(epoch);
        *entry = (*entry).max(epoch);
        self.save(&epochs)
    }

    /// Forgets `store`, so its next unlock accepts an older file (Open Anyway).
    pub fn forget(&self, store: &str) -> io::Result<()> {
        let mut epochs = self.load()?;
        if epochs.remove(store).is_some() {
            self.save(&epochs)?;
        }
        Ok(())
    }

    fn save(&self, epochs: &BTreeMap<String, i64>) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(epochs).map_err(io::Error::other)?;
        write_atomic(&self.path, &json)
    }
}

fn read(path: &Path) -> io::Result<BTreeMap<String, i64>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error),
    }
}
