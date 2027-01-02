//! The highest epoch this machine saw of each store (ADR-002), for the rollback check:
//! `seen.json` in the state folder. Not secret: store ids and numbers only.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::folders;
use crate::store::file::{sibling, write_atomic};
use crate::store::item_id;

#[derive(Clone, Debug)]
pub struct Seen {
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum SeenVersion {
    Current { epoch: i64, kid: String },
    Legacy(i64),
}

impl SeenVersion {
    pub(crate) fn epoch(&self) -> i64 {
        match self {
            Self::Current { epoch, .. } | Self::Legacy(epoch) => *epoch,
        }
    }

    pub(crate) fn kid(&self) -> Option<&str> {
        match self {
            Self::Current { kid, .. } => Some(kid),
            Self::Legacy(_) => None,
        }
    }
}

impl Seen {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `seen.json` in the state folder (`folders`).
    pub fn path() -> Option<PathBuf> {
        Some(folders::state()?.join("seen.json"))
    }

    fn load(&self) -> io::Result<BTreeMap<String, SeenVersion>> {
        read(&self.path)
    }

    /// The highest epoch seen of `store`, or `None` on its first open here.
    pub fn get(&self, store: &str) -> io::Result<Option<i64>> {
        Ok(self.latest(store)?.map(|version| version.epoch()))
    }

    pub(crate) fn latest(&self, store: &str) -> io::Result<Option<SeenVersion>> {
        Ok(self.load()?.remove(store))
    }

    /// Remembers this version, keeping an already-known epoch and requiring explicit approval
    /// to change the remembered key.
    pub(crate) fn record(&self, store: &str, epoch: i64, kid: &str) -> io::Result<()> {
        let mut epochs = self.load()?;
        let mut epoch = epoch;
        if let Some(previous) = epochs.get(store) {
            if let Some(known) = previous.kid() {
                if known != kid {
                    return Err(io::Error::other("the remembered store key changed"));
                }
                if previous.epoch() >= epoch {
                    return Ok(());
                }
            }
            epoch = epoch.max(previous.epoch());
        }
        epochs.insert(
            store.to_owned(),
            SeenVersion::Current {
                epoch,
                kid: kid.to_owned(),
            },
        );
        self.save(&epochs)
    }

    /// Records an explicitly accepted version. Keep unreadable contents for troubleshooting.
    pub(crate) fn replace(
        &self,
        store: &str,
        epoch: i64,
        kid: &str,
    ) -> io::Result<Option<PathBuf>> {
        let (mut epochs, preserved) = match self.load() {
            Ok(epochs) => (epochs, None),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                let preserved = sibling(&self.path, &format!(".damaged-{}", item_id()));
                write_atomic(&preserved, &fs::read(&self.path)?)?;
                (BTreeMap::new(), Some(preserved))
            }
            Err(error) => return Err(error),
        };
        let version = SeenVersion::Current {
            epoch,
            kid: kid.to_owned(),
        };
        if epochs.get(store) != Some(&version) {
            epochs.insert(store.to_owned(), version);
            if let Err(error) = self.save(&epochs) {
                if let Some(path) = &preserved {
                    let _ = fs::remove_file(path);
                }
                return Err(error);
            }
        }
        Ok(preserved)
    }

    fn save(&self, epochs: &BTreeMap<String, SeenVersion>) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(epochs).map_err(io::Error::other)?;
        write_atomic(&self.path, &json)
    }
}

fn read(path: &Path) -> io::Result<BTreeMap<String, SeenVersion>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error),
    }
}
