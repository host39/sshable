//! The highest epoch this machine saw of each store (ADR-002), for the rollback check:
//! `seen.json` in the state folder. Not secret: store ids and numbers only.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::folders;
use crate::store::file::{sibling, write_atomic};
use crate::store::item_id;

#[derive(Clone, Debug)]
pub struct Seen {
    path: PathBuf,
}

impl Seen {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `seen.json` in the state folder (`folders`).
    pub fn path() -> Option<PathBuf> {
        Some(folders::state()?.join("seen.json"))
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
        if epochs.get(store).is_some_and(|previous| *previous >= epoch) {
            return Ok(());
        }
        epochs.insert(store.to_owned(), epoch);
        self.save(&epochs)
    }

    /// Records an explicitly accepted version. Keep unreadable contents for troubleshooting.
    pub(crate) fn replace(&self, store: &str, epoch: i64) -> io::Result<Option<PathBuf>> {
        let (mut epochs, preserved) = match self.load() {
            Ok(epochs) => (epochs, None),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                let preserved = sibling(&self.path, &format!(".damaged-{}", item_id()));
                write_atomic(&preserved, &fs::read(&self.path)?)?;
                (BTreeMap::new(), Some(preserved))
            }
            Err(error) => return Err(error),
        };
        if epochs.insert(store.to_owned(), epoch) != Some(epoch)
            && let Err(error) = self.save(&epochs)
        {
            if let Some(path) = &preserved {
                let _ = fs::remove_file(path);
            }
            return Err(error);
        }
        Ok(preserved)
    }

    fn save(&self, epochs: &BTreeMap<String, i64>) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(epochs).map_err(io::Error::other)?;
        write_atomic(&self.path, &json)
    }
}

fn read(path: &Path) -> io::Result<BTreeMap<String, i64>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error),
    }
}
