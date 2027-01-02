//! The encrypted store (ADR-002, #14): one file holding every host and secret, sealed with
//! RSAuth's offline vault and opened with the store password or a hardware key (#15).
//!
//! Hosts and keys (#16) change through [`Store::add_host`] and its siblings, which save at once.
//!
//! A [`Store`] holds the file's lock from open to drop. It starts locked; [`Store::unlock`] opens
//! the data key and the body, and [`Store::lock`] wipes both from memory.

mod body;
mod cost;
mod error;
mod file;
pub(crate) use crate::store::file::write_atomic;
mod host;
mod key;
mod pin;
mod rotate;
mod seen;

pub use crate::store::body::{Body, SecurityKey};
pub use crate::store::cost::Cost;
pub use crate::store::error::StoreError;
pub use crate::store::host::{
    Change, Host, HostInput, HostSummary, QuickSecret, SecretInput, Totp, TotpAlgorithm,
    fingerprint,
};
pub(crate) use crate::store::host::{address, normalize};
pub use crate::store::key::{Key, KeyInput, KeyKind, KeySummary, KeyType};
pub use crate::store::rotate::Rotated;
pub use crate::store::seen::Seen;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, UNIX_EPOCH};

use rsauth::vault::{
    Changes, Header, KdfParams, Keys, OsRandom, Random, RecoveryKey, Secret, Slot, SlotKind,
    encoding, new_id, unlock,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::folders;
use crate::store::file::{FORMAT, Lock, StoreFile, sibling, write_atomic_checked};
use crate::store::pin::Pins;
use crate::store::rotate::Rotation;

/// Random bytes in a host, key or quick secret id.
const ITEM_ID_BYTES: usize = 12;

/// The label of the body's encryption, bound with the format, store id, key id and epoch.
const BODY_LABEL: &str = "sshable/store/body/v1";
/// The generic label of the password slot: labels sit in the plaintext header.
const PASSWORD_LABEL: &str = "password";
/// The generic label of the recovery key slot.
const RECOVERY_LABEL: &str = "recovery";
/// The generic labels of hardware key slots are this and a number.
const SECURITY_KEY_LABEL: &str = "key-";
/// The most hardware keys one store takes (ADR-002).
const SECURITY_KEYS: usize = 10;
/// How many hardware keys must remain before the password can go, so one lost key locks no one out.
const KEYS_WITHOUT_PASSWORD: usize = 2;
const STORE_ID_BYTES: usize = 16;

#[derive(PartialEq, Eq)]
pub(crate) enum HostEdit {
    Unchanged,
    Retry,
    Reconnect,
}

pub(crate) enum HostKeyProof<'a> {
    Password(Option<&'a str>),
    SecurityKey,
}

pub struct Store {
    path: PathBuf,
    seen: Seen,
    seen_epoch: Option<i64>,
    seen_key: Option<String>,
    reset_seen: bool,
    seen_warning: Option<SeenWarning>,
    cost: Cost,
    file: StoreFile,
    revision: [u8; 32],
    previous: Option<RecoveryPreview>,
    preserved: Option<PathBuf>,
    restored_without_password: bool,
    open: Option<Box<Open>>,
    _lock: Lock,
}

struct RecoveryPreview {
    original: Option<[u8; 32]>,
}

pub(crate) struct PreviousSelection {
    file: StoreFile,
    revision: [u8; 32],
    preview: RecoveryPreview,
}

enum SeenWarning {
    SaveFailed,
    Preserved(PathBuf),
}

/// The unlocked state: the data key and the body, both wiped when dropped. Boxed, so its
/// pages stay locked in memory with the key's and the body's.
struct Open {
    /// Shared with a hardware key's enrollment while it runs, which locking cancels.
    keys: Arc<Keys>,
    body: Body,
    /// The new data key while its security keys are touched one by one (#50).
    rotation: Option<Rotation>,
    /// Dropped last, after the key and the body are wiped.
    pins: Pins,
}

impl Open {
    fn new(keys: Keys, body: Body) -> Box<Self> {
        let mut open = Box::new(Self {
            keys: Arc::new(keys),
            body,
            rotation: None,
            pins: Pins::default(),
        });
        open.pin();
        open
    }

    /// Locks the pages of the key and the body, after unlocking the old ones: locks do not nest,
    /// so unlocking later could free a page both hold.
    fn pin(&mut self) {
        self.pins = Pins::default();
        let mut ranges = self.body.regions();
        ranges.push((std::ptr::from_ref(self) as usize, size_of::<Self>()));
        ranges.push((Arc::as_ptr(&self.keys) as usize, size_of::<Keys>()));
        self.pins = Pins::new(ranges);
    }
}

impl Store {
    /// `store.sshable` in the store folder (`folders`).
    pub fn path() -> Option<PathBuf> {
        Some(folders::data()?.join("store.sshable"))
    }

    /// Creates an empty store at `path` that opens with `password`, and leaves it unlocked.
    pub fn create(path: &Path, seen: Seen, cost: Cost, password: &str) -> Result<Self, StoreError> {
        let lock = Lock::take(path)?;
        if path.exists() {
            return Err(StoreError::Exists(path.to_owned()));
        }
        let keys = Keys::generate(&mut OsRandom);
        let id = new_id(&mut OsRandom);
        let slot = password_slot(&keys, &cost, &id, password, cost.params(&mut OsRandom))?;
        let vault = keys.create(vec![slot], 1)?.header();
        let mut store = [0u8; STORE_ID_BYTES];
        OsRandom.fill(&mut store);
        let store = encoding::encode(&store);
        let body = Body::default();
        let file = StoreFile {
            body: seal(&keys, &store, &vault, &body)?,
            format: FORMAT.to_owned(),
            store,
            vault,
        };
        let bytes = encode(&file)?;
        write_store(path, &bytes, false, None)?;
        let mut store = Self {
            path: path.to_owned(),
            seen,
            seen_epoch: None,
            seen_key: None,
            reset_seen: false,
            seen_warning: None,
            cost,
            file,
            revision: Sha256::digest(&bytes).into(),
            previous: None,
            preserved: None,
            restored_without_password: false,
            open: Some(Open::new(keys, body)),
            _lock: lock,
        };
        store.remember();
        tracing::info!(epoch = store.file.vault.epoch, "native.store.created");
        Ok(store)
    }

    /// Opens the store at `path`, locked. Refuses another format before reading further.
    pub fn open(path: &Path, seen: Seen, cost: Cost) -> Result<Self, StoreError> {
        let lock = Lock::take(path)?;
        Self::from_bytes(path, seen, cost, lock, &fs::read(path)?)
    }

    fn from_bytes(
        path: &Path,
        seen: Seen,
        cost: Cost,
        lock: Lock,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        Ok(Self {
            path: path.to_owned(),
            seen,
            seen_epoch: None,
            seen_key: None,
            reset_seen: false,
            seen_warning: None,
            cost,
            file: StoreFile::parse(bytes)?,
            revision: Sha256::digest(bytes).into(),
            previous: None,
            preserved: None,
            restored_without_password: false,
            open: None,
            _lock: lock,
        })
    }

    pub(crate) fn previous_info(path: &Path) -> Option<(i64, Option<u64>)> {
        let path = sibling(path, ".previous");
        let file = StoreFile::parse(&fs::read(&path).ok()?).ok()?;
        let modified = fs::metadata(path)
            .and_then(|info| info.modified())
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|age| age.as_secs());
        Some((file.vault.epoch, modified))
    }

    pub(crate) fn open_previous(path: &Path, seen: Seen, cost: Cost) -> Result<Self, StoreError> {
        let lock = Lock::take(path)?;
        let original = match fs::read(path) {
            Ok(bytes) if StoreFile::parse(&bytes).is_ok() => return Err(StoreError::Changed),
            Ok(bytes) => Some(Sha256::digest(&bytes).into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let bytes = fs::read(sibling(path, ".previous"))?;
        let mut store = Self::from_bytes(path, seen, cost, lock, &bytes)?;
        store.previous = Some(RecoveryPreview { original });
        Ok(store)
    }

    pub(crate) fn prepare_previous(&self) -> Result<PreviousSelection, StoreError> {
        if !self.is_locked() {
            return Err(StoreError::Invalid(
                "Lock the store before opening its previous copy.",
            ));
        }
        self.check_revision()?;
        let original = self
            .previous
            .as_ref()
            .map_or(Some(self.revision), |copy| copy.original);
        let bytes = fs::read(sibling(&self.path, ".previous"))?;
        let file = StoreFile::parse(&bytes)?;
        if file.store != self.file.store {
            return Err(StoreError::Invalid(
                "The previous copy belongs to a different store.",
            ));
        }
        Ok(PreviousSelection {
            file,
            revision: Sha256::digest(&bytes).into(),
            preview: RecoveryPreview { original },
        })
    }

    pub(crate) fn select_previous(&mut self, previous: PreviousSelection) {
        self.use_file(previous.file);
        self.revision = previous.revision;
        self.previous = Some(previous.preview);
    }

    pub(crate) fn using_previous(&self) -> bool {
        self.previous.is_some()
    }

    pub(crate) fn preserved_path(&self) -> Option<&Path> {
        self.preserved.as_deref()
    }

    pub(crate) fn restored_without_password(&self) -> bool {
        self.restored_without_password
    }

    /// Refreshes a locked store from disk, leaving an unlocked copy available for export.
    pub(crate) fn refresh_for_unlock(&mut self) -> Result<bool, StoreError> {
        if self.using_previous() {
            self.check_revision()?;
            return Ok(false);
        }
        let bytes = fs::read(&self.path)?;
        let revision = Sha256::digest(&bytes).into();
        if self.revision != revision {
            if !self.is_locked() {
                return Err(StoreError::Changed);
            }
            self.use_file(StoreFile::parse(&bytes)?);
            self.revision = revision;
            return Ok(true);
        }
        Ok(false)
    }

    fn check_revision(&self) -> Result<(), StoreError> {
        if let Some(preview) = &self.previous {
            read_expected(&self.path, preview.original)?;
            read_expected(&sibling(&self.path, ".previous"), Some(self.revision))?;
        } else {
            read_expected(&self.path, Some(self.revision))?;
        }
        Ok(())
    }

    fn restore_previous(&mut self) -> Result<bool, StoreError> {
        let Some(preview) = &self.previous else {
            return Ok(false);
        };
        let original = read_expected(&self.path, preview.original)?;
        let backup = sibling(&self.path, ".previous");
        let copy = read_expected(&backup, Some(self.revision))?.ok_or(StoreError::Changed)?;
        let preserved = original
            .map(|bytes| {
                let archive = sibling(&self.path, &format!(".damaged-{}", item_id()));
                write_atomic(&archive, &bytes)?;
                Ok::<PathBuf, StoreError>(archive)
            })
            .transpose()?;
        write_atomic_checked(&self.path, &copy, || self.check_revision())?;
        self.previous = None;
        self.preserved = preserved;
        Ok(true)
    }

    /// Reopens the same path without trying to take its lock a second time.
    pub(crate) fn reopen(&mut self, path: &Path) -> Result<bool, StoreError> {
        let same = path == self.path
            || fs::canonicalize(&self.path)
                .is_ok_and(|current| fs::canonicalize(path).is_ok_and(|other| other == current));
        if !same {
            return Ok(false);
        }
        let bytes = fs::read(path)?;
        let file = StoreFile::parse(&bytes)?;
        self.lock();
        self.previous = None;
        self.preserved = None;
        self.restored_without_password = false;
        self.use_file(file);
        self.revision = Sha256::digest(&bytes).into();
        Ok(true)
    }

    fn use_file(&mut self, file: StoreFile) {
        if file.store != self.file.store {
            self.seen_epoch = None;
            self.seen_key = None;
            self.reset_seen = false;
            self.seen_warning = None;
        }
        self.file = file;
    }

    pub fn is_locked(&self) -> bool {
        self.open.is_none()
    }

    /// Opens the data key and the body with the store password. A store this machine saw at a
    /// higher epoch is refused ([`StoreError::Rollback`]). On a
    /// machine that unlocks in under half a second the password slot gets more passes.
    pub fn unlock(&mut self, password: &str) -> Result<(), StoreError> {
        self.refresh_for_unlock()?;
        self.unlock_loaded(password, false)
    }

    pub(crate) fn unlock_loaded(&mut self, password: &str, anyway: bool) -> Result<(), StoreError> {
        let slot = self.password()?.clone();
        let seen = self.checked_epoch(anyway)?;
        let started = Instant::now();
        let keys = unlock(
            &self.file.vault,
            &slot.id,
            &Secret::Passphrase(password),
            seen,
        )?;
        let elapsed = started.elapsed();
        self.unlock_with(keys, anyway)?;
        if let Some(kdf) = slot.kdf
            && let Some(passes) = self.cost.raise(kdf.t, elapsed)
            && let Err(error) = self.rewrap(&slot.id, password, passes, kdf)
        {
            // The store is open either way; the next fast unlock tries again.
            tracing::warn!(error = %error, "native.store.cost.raise-failed");
        }
        Ok(())
    }

    /// Opens the body with `keys`, which a hardware key unwrapped from this store's
    /// [`Store::vault`] (#15).
    pub(crate) fn unlock_with(&mut self, keys: Keys, anyway: bool) -> Result<(), StoreError> {
        let opened = self.authenticated(keys)?;
        self.confirm_current_history(anyway)?;
        let restored = self.restore_previous()?;
        self.open = Some(opened);
        self.reset_seen |= anyway || restored;
        self.remember();
        tracing::info!(epoch = self.file.vault.epoch, "native.store.unlocked");
        Ok(())
    }

    fn authenticated(&self, keys: Keys) -> Result<Box<Open>, StoreError> {
        self.check_revision()?;
        let body = open_body(&keys, &self.file)?;
        self.check_revision()?;
        Ok(Open::new(keys, body))
    }

    /// The store's id, its header and the newest epoch seen here: what a hardware key unlocks.
    pub(crate) fn vault(&self) -> Result<(String, Header, Option<i64>), StoreError> {
        self.vault_for_unlock(false)
    }

    pub(crate) fn vault_for_unlock(
        &self,
        anyway: bool,
    ) -> Result<(String, Header, Option<i64>), StoreError> {
        Ok((
            self.file.store.clone(),
            self.file.vault.clone(),
            self.checked_epoch(anyway)?,
        ))
    }

    fn checked_epoch(&self, anyway: bool) -> Result<Option<i64>, StoreError> {
        if anyway || self.using_previous() {
            return Ok(None);
        }
        let disk = if self.reset_seen {
            None
        } else {
            match self.seen.latest(&self.file.store) {
                Ok(version) => version,
                Err(_) if self.seen_epoch.is_some() => None,
                Err(_) => return Err(StoreError::SeenUnavailable),
            }
        };
        if disk
            .as_ref()
            .and_then(|version| version.kid())
            .or(self.seen_key.as_deref())
            .is_some_and(|kid| kid != self.file.vault.kid)
        {
            return Err(StoreError::StoreKeyChanged);
        }
        Ok(disk.map(|version| version.epoch()).max(self.seen_epoch))
    }

    fn confirm_current_history(&self, anyway: bool) -> Result<(), StoreError> {
        if self
            .checked_epoch(anyway)?
            .is_some_and(|seen| seen > self.file.vault.epoch)
        {
            return Err(StoreError::Rollback);
        }
        Ok(())
    }

    pub(crate) fn seen_warning(&self) -> Option<String> {
        self.seen_warning.as_ref().map(|warning| match warning {
            SeenWarning::SaveFailed => "SSHable could not save seen.json. Rollback history is available in memory until SSHable quits.".to_owned(),
            SeenWarning::Preserved(path) => format!(
                "SSHable rebuilt seen.json and kept the unreadable copy at {}.",
                path.display()
            ),
        })
    }

    /// The data key, to wrap it for a new hardware key while the store stays usable.
    pub(crate) fn data_key(&self) -> Result<Arc<Keys>, StoreError> {
        Ok(Arc::clone(
            &self.open.as_ref().ok_or(StoreError::Locked)?.keys,
        ))
    }

    /// Whether the store opens with a password.
    pub fn has_password(&self) -> bool {
        self.password().is_ok()
    }

    /// The hardware keys that open the store by slot id, with their names while unlocked.
    pub fn security_keys(&self) -> Vec<(String, Option<String>)> {
        let names = self.body().map_or(&[][..], |body| &body.security_keys);
        let slots = self.file.vault.slots.iter();
        let mut keys: Vec<&Slot> = slots
            .filter(|slot| slot.kind == SlotKind::SecurityKey)
            .collect();
        // The vault orders slots by their random ids; the labels are numbered.
        keys.sort_by_key(|slot| (slot.label.len(), &slot.label));
        keys.into_iter()
            .map(|slot| {
                let named = names.iter().find(|key| key.id == slot.id);
                (slot.id.clone(), named.map(|key| key.name.clone()))
            })
            .collect()
    }

    fn security_key_count(&self) -> usize {
        let slots = self.file.vault.slots.iter();
        slots
            .filter(|slot| slot.kind == SlotKind::SecurityKey)
            .count()
    }

    /// Checks that a hardware key called `name` can be added, and returns the free generic label
    /// for its slot.
    pub(crate) fn security_key_label(&self, name: &str) -> Result<String, StoreError> {
        let taken = &self.body()?.security_keys;
        let name = host::name(name, "The security key needs a name.")?;
        if taken.iter().any(|key| key.name == name) {
            return Err(StoreError::Invalid(
                "Another security key already has this name.",
            ));
        }
        if self.security_key_count() >= SECURITY_KEYS {
            return Err(StoreError::Invalid(
                "A store takes at most 10 security keys. Remove one first.",
            ));
        }
        let slots = &self.file.vault.slots;
        (1..=SECURITY_KEYS)
            .map(|number| format!("{SECURITY_KEY_LABEL}{number}"))
            .find(|label| slots.iter().all(|slot| slot.label != *label))
            .ok_or(StoreError::Damaged)
    }

    /// Adds the hardware key slot RSAuth's `enroll` made and tried, under `name`.
    pub(crate) fn add_security_key(&mut self, slot: Slot, name: &str) -> Result<(), StoreError> {
        // The store may have changed while the person touched the key.
        self.security_key_label(name)?;
        let mut body = self.body()?.clone();
        body.security_keys.push(SecurityKey {
            id: slot.id.clone(),
            name: name.trim().to_owned(),
        });
        self.commit(|changes| changes.insert(slot), Some(body), true)?;
        tracing::info!(epoch = self.file.vault.epoch, "native.store.key-added");
        Ok(())
    }

    /// Removes hardware key `id`, unless it is the last way in. The previous copy is replaced
    /// too; copies made elsewhere keep opening with the key.
    pub fn remove_security_key(&mut self, id: &str) -> Result<(), StoreError> {
        let mut body = self.body()?.clone();
        let slots = &self.file.vault.slots;
        if !slots
            .iter()
            .any(|slot| slot.id == id && slot.kind == SlotKind::SecurityKey)
        {
            return Err(StoreError::NotFound);
        }
        // A recovery key alone is no way to use the store every day.
        let ways = slots
            .iter()
            .filter(|slot| slot.kind != SlotKind::RecoveryKey);
        if ways.count() == 1 {
            return Err(StoreError::LastWay);
        }
        body.security_keys.retain(|key| key.id != id);
        self.commit(|changes| changes.remove(id), Some(body), true)?;
        tracing::info!(epoch = self.file.vault.epoch, "native.store.key-removed");
        Ok(())
    }

    /// Removes the password, checked once more, while at least two hardware keys remain.
    pub fn remove_password(&mut self, current: &str) -> Result<(), StoreError> {
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        let slot = self.password()?;
        open.keys.confirm(slot, &Secret::Passphrase(current))?;
        if self.security_key_count() < KEYS_WITHOUT_PASSWORD {
            return Err(StoreError::LastWay);
        }
        let id = slot.id.clone();
        self.commit(|changes| changes.remove(id), None, true)?;
        tracing::info!(
            epoch = self.file.vault.epoch,
            "native.store.password-removed"
        );
        Ok(())
    }

    /// Gives a store that opens only with hardware keys a password again.
    pub fn set_password(&mut self, new: &str) -> Result<(), StoreError> {
        if self.has_password() {
            return Err(StoreError::Invalid(
                "The store already has a password. Change it instead.",
            ));
        }
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        let id = new_id(&mut OsRandom);
        let params = self.cost.params(&mut OsRandom);
        let slot = password_slot(&open.keys, &self.cost, &id, new, params)?;
        self.commit(|changes| changes.insert(slot), None, true)?;
        tracing::info!(epoch = self.file.vault.epoch, "native.store.password-set");
        Ok(())
    }

    /// Whether a recovery key opens the store.
    pub fn has_recovery_key(&self) -> bool {
        self.recovery().is_some()
    }

    fn recovery(&self) -> Option<&Slot> {
        let mut slots = self.file.vault.slots.iter();
        slots.find(|slot| slot.kind == SlotKind::RecoveryKey)
    }

    /// Checks `password` once more before a new way in is made, so an unlocked window alone gives
    /// no one lasting access. A store without a password has nothing to check.
    pub(crate) fn confirm(&self, password: Option<&str>) -> Result<(), StoreError> {
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        if let Ok(slot) = self.password() {
            let password = password.ok_or(StoreError::WrongPassword)?;
            open.keys.confirm(slot, &Secret::Passphrase(password))?;
        }
        Ok(())
    }

    /// Makes a recovery key, in place of the one before, and returns it to write down. It is not
    /// kept anywhere. Checks the password of a store that has one.
    pub fn new_recovery_key(
        &mut self,
        password: Option<&str>,
    ) -> Result<Zeroizing<String>, StoreError> {
        self.confirm(password)?;
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        let key = RecoveryKey::generate(&mut OsRandom);
        let old = self.recovery().map(|slot| slot.id.clone());
        let id = old.clone().unwrap_or_else(|| new_id(&mut OsRandom));
        let slot = open
            .keys
            .recovery(&mut OsRandom, &id, RECOVERY_LABEL, &key)?;
        open.keys.confirm(&slot, &Secret::RecoveryKey(&key))?;
        self.commit(
            |changes| match old {
                Some(_) => changes.replace(slot),
                None => changes.insert(slot),
            },
            None,
            true,
        )?;
        tracing::info!(epoch = self.file.vault.epoch, "native.store.recovery-made");
        Ok(Zeroizing::new(key.format()))
    }

    /// Removes the recovery key. It never counts as the last way in, so it can always go.
    pub fn remove_recovery_key(&mut self) -> Result<(), StoreError> {
        let id = self.recovery().ok_or(StoreError::NotFound)?.id.clone();
        self.commit(|changes| changes.remove(id), None, true)?;
        tracing::info!(
            epoch = self.file.vault.epoch,
            "native.store.recovery-removed"
        );
        Ok(())
    }

    /// Opens the store with its recovery key and gives it the password `new`, in place of the
    /// forgotten one.
    pub fn recover(&mut self, key: &str, new: &str) -> Result<(), StoreError> {
        self.refresh_for_unlock()?;
        self.recover_loaded(key, new, false)
    }

    pub(crate) fn recover_loaded(
        &mut self,
        key: &str,
        new: &str,
        anyway: bool,
    ) -> Result<(), StoreError> {
        let key = RecoveryKey::parse(key)?;
        let slot = self.recovery().ok_or(StoreError::NotFound)?;
        let seen = self.checked_epoch(anyway)?;
        let keys = unlock(&self.file.vault, &slot.id, &Secret::RecoveryKey(&key), seen).map_err(
            |error| match StoreError::from(error) {
                StoreError::WrongPassword => {
                    StoreError::Invalid("This recovery key does not open the store.")
                }
                error => error,
            },
        )?;
        let old = self.password().ok().map(|slot| slot.id.clone());
        let id = old.clone().unwrap_or_else(|| new_id(&mut OsRandom));
        // A password that is too short is refused before the store opens.
        let params = self.cost.params(&mut OsRandom);
        let slot = password_slot(&keys, &self.cost, &id, new, params)?;
        let recovered = self.authenticated(keys)?;
        self.confirm_current_history(anyway)?;
        let restored = self.restore_previous()?;
        if restored {
            self.reset_seen = true;
            self.remember();
        }
        let previous_open = self.open.replace(recovered);
        let previous_epoch = self.seen_epoch;
        let previous_key = self.seen_key.clone();
        let previous_reset = self.reset_seen;
        if anyway || restored {
            self.seen_epoch = Some(self.file.vault.epoch);
            self.seen_key = Some(self.file.vault.kid.clone());
            self.reset_seen = true;
        }
        if let Err(error) = self.commit(
            |changes| match old {
                Some(_) => changes.replace(slot),
                None => changes.insert(slot),
            },
            None,
            true,
        ) {
            self.open = previous_open;
            self.seen_epoch = previous_epoch;
            self.seen_key = previous_key;
            self.reset_seen = previous_reset;
            if restored {
                self.restored_without_password = true;
                return Err(StoreError::RestoredPasswordFailed);
            }
            return Err(error);
        }
        self.restored_without_password = false;
        tracing::info!(epoch = self.file.vault.epoch, "native.store.recovered");
        Ok(())
    }

    /// Wipes the data key and the body from memory. The file stays open and locked to others.
    pub fn lock(&mut self) {
        if self.open.take().is_some() {
            tracing::info!("native.store.locked");
        }
    }

    /// The decrypted body while unlocked.
    pub fn body(&self) -> Result<&Body, StoreError> {
        Ok(&self.open.as_ref().ok_or(StoreError::Locked)?.body)
    }

    /// Replaces the body and saves the store (a new epoch, a fresh nonce).
    pub fn save(&mut self, body: Body) -> Result<(), StoreError> {
        // Replacing a slot with itself moves the epoch and the seal forward, which the body is
        // bound to, so an older body never pairs with this header.
        let slot = self
            .file
            .vault
            .slots
            .first()
            .cloned()
            .ok_or(StoreError::Damaged)?;
        self.commit(|changes| changes.replace(slot), Some(body), false)
    }

    /// The hosts for the list window, in the order they were added.
    pub fn hosts(&self) -> Result<Vec<HostSummary>, StoreError> {
        Ok(self.body()?.hosts())
    }

    /// The stored keys for the host form.
    pub fn keys(&self) -> Result<Vec<KeySummary>, StoreError> {
        self.body()?.keys()
    }

    /// Adds a host and saves. Returns its id.
    pub fn add_host(&mut self, input: &HostInput) -> Result<String, StoreError> {
        let id = item_id();
        let mut body = self.body()?.clone();
        body.add_host(id.clone(), input, &mut item_id)?;
        self.save(body)?;
        tracing::info!(host_id = %id, "native.host.added");
        Ok(id)
    }

    /// Saves the edit and reports whether it changes the host’s sign-in.
    pub fn edit_host(&mut self, id: &str, input: &HostInput) -> Result<bool, StoreError> {
        self.edit_host_confirmed(id, input, HostKeyProof::Password(None))
            .map(|edit| edit != HostEdit::Unchanged)
    }

    pub(crate) fn edit_host_confirmed(
        &mut self,
        id: &str,
        input: &HostInput,
        proof: HostKeyProof<'_>,
    ) -> Result<HostEdit, StoreError> {
        let before = self.body()?;
        let mut body = before.clone();
        body.edit_host(id, input, &mut item_id)?;
        let old = before.host(id)?;
        let new = body.host(id)?;
        self.confirm_host_keys(old, new, input, proof)?;
        let edit = if old.address != new.address
            || old.port != new.port
            || old.user != new.user
            || old.host_keys.iter().any(|key| !new.host_keys.contains(key))
        {
            HostEdit::Reconnect
        } else if old.password != new.password
            || old.totp != new.totp
            || old.key != new.key
            || old.security_key != new.security_key
            || old.host_keys != new.host_keys
        {
            HostEdit::Retry
        } else {
            HostEdit::Unchanged
        };
        self.save(body)?;
        tracing::info!(host_id = %id, "native.host.edited");
        Ok(edit)
    }

    /// Resolves retained credentials for a Test Connection after checking added host keys.
    pub(crate) fn draft_host(
        &self,
        id: Option<&str>,
        input: &HostInput,
        proof: HostKeyProof<'_>,
    ) -> Result<Zeroizing<Host>, StoreError> {
        let body = self.body()?;
        let draft = Zeroizing::new(body.draft(id, input)?);
        if let Some(id) = id {
            self.confirm_host_keys(body.host(id)?, &draft, input, proof)?;
        }
        Ok(draft)
    }

    fn confirm_host_keys(
        &self,
        old: &Host,
        new: &Host,
        input: &HostInput,
        proof: HostKeyProof<'_>,
    ) -> Result<(), StoreError> {
        let added = new.host_keys.iter().any(|key| !old.host_keys.contains(key));
        let keeps_credential = (old.password.is_some() && matches!(input.password, Change::Keep))
            || (old.totp.is_some() && matches!(input.totp, Change::Keep))
            || (old.key.is_some() && old.key == new.key)
            || (old.security_key.is_some() && old.security_key == new.security_key);
        if !added || !keeps_credential {
            return Ok(());
        }
        match proof {
            HostKeyProof::SecurityKey => Ok(()),
            HostKeyProof::Password(Some(password)) if self.has_password() => {
                self.confirm(Some(password))
            }
            HostKeyProof::Password(_) if !self.has_password() => Err(StoreError::Invalid(
                "Verify a store security key, or re-enter the host password and one-time code secret and clear or replace the saved SSH key.",
            )),
            HostKeyProof::Password(_) => Err(StoreError::Invalid(
                "Confirm with your store password or a store security key to use saved credentials with a new host key.",
            )),
        }
    }

    /// Removes host `id` and saves. Disabling it first is the caller's part (#17).
    pub fn remove_host(&mut self, id: &str) -> Result<(), StoreError> {
        let mut body = self.body()?.clone();
        body.remove_host(id)?;
        self.save(body)?;
        tracing::info!(host_id = %id, "native.host.removed");
        Ok(())
    }

    /// Imports, generates or adds a key and saves. Returns its id.
    pub fn add_key(&mut self, input: &KeyInput) -> Result<String, StoreError> {
        let key = Key::new(item_id(), input, &mut OsRandom)?;
        let id = key.id.clone();
        let mut body = self.body()?.clone();
        body.add_key(key)?;
        self.save(body)?;
        tracing::info!(key_id = %id, "native.key.added");
        Ok(id)
    }

    /// Removes a key no host uses and saves.
    pub fn remove_key(&mut self, id: &str) -> Result<(), StoreError> {
        let mut body = self.body()?.clone();
        body.remove_key(id)?;
        self.save(body)?;
        tracing::info!(key_id = %id, "native.key.removed");
        Ok(())
    }

    /// Changes the store password: only the password slot is rewrapped, the hosts are not
    /// re-encrypted. The previous copy is replaced too, so it never keeps the old password.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), StoreError> {
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        let slot = self.password()?;
        open.keys.confirm(slot, &Secret::Passphrase(current))?;
        let kdf = slot.kdf.clone().ok_or(StoreError::Damaged)?;
        let fresh = KdfParams {
            salt: KdfParams::generate(&mut OsRandom).salt,
            ..kdf
        };
        let slot = password_slot(&open.keys, &self.cost, &slot.id, new, fresh)?;
        self.commit(|changes| changes.replace(slot), None, true)?;
        tracing::info!(
            epoch = self.file.vault.epoch,
            "native.store.password-changed"
        );
        Ok(())
    }

    /// Writes a copy of the store file to `to`, for another machine (#20). The copy opens with
    /// the same password and keys and carries every host with its pinned host keys; nothing
    /// machine-specific is in the file. From then on it is a separate store: nothing syncs. Works
    /// while locked, since the copy is the encrypted file as last saved.
    pub fn export(&self, to: &Path) -> Result<(), StoreError> {
        if beside(to, &self.path)? {
            return Err(StoreError::Invalid(
                "Choose another place for the copy: the store and its own files live there.",
            ));
        }
        write_atomic(to, &encode(&self.file)?)?;
        tracing::info!(epoch = self.file.vault.epoch, "native.store.exported");
        Ok(())
    }

    fn password(&self) -> Result<&Slot, StoreError> {
        self.file
            .vault
            .slots
            .iter()
            .find(|slot| slot.kind == SlotKind::Passphrase)
            .ok_or(StoreError::WrongPassword)
    }

    /// Rewraps the password slot with `passes` passes and a fresh salt.
    fn rewrap(
        &mut self,
        id: &str,
        password: &str,
        passes: u32,
        kdf: KdfParams,
    ) -> Result<(), StoreError> {
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        let raised = KdfParams {
            t: passes,
            salt: KdfParams::generate(&mut OsRandom).salt,
            ..kdf
        };
        let slot =
            open.keys
                .passphrase_with(&mut OsRandom, id, PASSWORD_LABEL, password, raised)?;
        self.commit(|changes| changes.replace(slot), None, true)?;
        tracing::info!(passes, "native.store.cost.raised");
        Ok(())
    }

    /// Writes the store with its slots changed by `change` and, when given, a new body. `slots`
    /// says the change touched a way in, so the previous copy gets the new file instead of the
    /// old one.
    fn commit(
        &mut self,
        change: impl FnOnce(Changes<'_>) -> Changes<'_>,
        body: Option<Body>,
        slots: bool,
    ) -> Result<(), StoreError> {
        let seen = self.checked_epoch(false)?;
        let open = self.open.as_mut().ok_or(StoreError::Locked)?;
        let (_, vault) = change(open.keys.change(&self.file.vault, seen)).finish()?;
        let sealed = seal(
            &open.keys,
            &self.file.store,
            &vault,
            body.as_ref().unwrap_or(&open.body),
        )?;
        let file = StoreFile {
            format: FORMAT.to_owned(),
            store: self.file.store.clone(),
            vault,
            body: sealed,
        };
        let bytes = encode(&file)?;
        write_store(&self.path, &bytes, slots, Some(self.revision))?;
        self.file = file;
        self.revision = Sha256::digest(&bytes).into();
        if let Some(body) = body {
            open.body = body;
            open.pin();
        }
        self.remember();
        Ok(())
    }

    /// Records the epoch just written. The change is on disk by now, so a failure here must not
    /// report it as failed (a new recovery key would be lost); the next unlock records it.
    fn remember(&mut self) {
        let epoch = self.file.vault.epoch;
        let kid = &self.file.vault.kid;
        self.seen_epoch = Some(epoch);
        self.seen_key = Some(kid.clone());
        let result = if self.reset_seen {
            self.seen.replace(&self.file.store, epoch, kid)
        } else {
            self.seen
                .record(&self.file.store, epoch, kid)
                .map(|()| None)
        };
        match result {
            Ok(preserved) => {
                self.reset_seen = false;
                if let Some(path) = preserved {
                    self.seen_warning = Some(SeenWarning::Preserved(path));
                } else if matches!(self.seen_warning, Some(SeenWarning::SaveFailed)) {
                    self.seen_warning = None;
                }
            }
            Err(error) => {
                self.seen_warning = Some(SeenWarning::SaveFailed);
                tracing::warn!(kind = ?error.kind(), "native.store.seen.record-failed");
            }
        }
    }
}

/// A random id for a host, key, quick secret or socket name.
pub(crate) fn item_id() -> String {
    let mut id = [0u8; ITEM_ID_BYTES];
    OsRandom.fill(&mut id);
    encoding::encode(&id)
}

/// A password slot at `kdf`'s cost, rebuilt with more passes when the first derivation was fast.
fn password_slot(
    keys: &Keys,
    cost: &Cost,
    id: &str,
    password: &str,
    kdf: KdfParams,
) -> Result<Slot, StoreError> {
    let started = Instant::now();
    let slot = keys.passphrase_with(&mut OsRandom, id, PASSWORD_LABEL, password, kdf.clone())?;
    let Some(passes) = cost.raise(kdf.t, started.elapsed()) else {
        return Ok(slot);
    };
    let raised = KdfParams {
        t: passes,
        salt: KdfParams::generate(&mut OsRandom).salt,
        ..kdf
    };
    Ok(keys.passphrase_with(&mut OsRandom, id, PASSWORD_LABEL, password, raised)?)
}

/// The associated fields of the body: the format, the store id, the key id and the epoch, so a
/// body never opens with another store's header or an older one of the same store.
fn seal(keys: &Keys, store: &str, vault: &Header, body: &Body) -> Result<String, StoreError> {
    let plain = body.pad()?;
    let epoch = vault.epoch.to_be_bytes();
    let fields: [&[u8]; 4] = [
        FORMAT.as_bytes(),
        store.as_bytes(),
        vault.kid.as_bytes(),
        &epoch,
    ];
    let sealed = keys.encrypt(&mut OsRandom, BODY_LABEL, &fields, &plain)?;
    Ok(encoding::encode(&sealed))
}

fn open_body(keys: &Keys, file: &StoreFile) -> Result<Body, StoreError> {
    let sealed = encoding::decode(&file.body, "body").map_err(|_| StoreError::Damaged)?;
    let epoch = file.vault.epoch.to_be_bytes();
    let fields: [&[u8]; 4] = [
        FORMAT.as_bytes(),
        file.store.as_bytes(),
        file.vault.kid.as_bytes(),
        &epoch,
    ];
    let plain = keys.decrypt(BODY_LABEL, &fields, &sealed)?;
    Body::unpad(&plain)
}

/// Whether `path` is the store at `store` or one of its own files (`.previous`, `.lock`, `.new`).
fn beside(path: &Path, store: &Path) -> io::Result<bool> {
    let (Some(name), Some(directory)) = (path.file_name(), path.parent()) else {
        return Ok(true);
    };
    let (Some(store_name), Some(store_directory)) = (store.file_name(), store.parent()) else {
        return Ok(false);
    };
    let directory = if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    };
    let same = match fs::canonicalize(directory) {
        Ok(directory) => directory == fs::canonicalize(store_directory)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    Ok(same
        && name
            .as_encoded_bytes()
            .starts_with(store_name.as_encoded_bytes()))
}

fn encode(file: &StoreFile) -> io::Result<Vec<u8>> {
    serde_json::to_vec_pretty(file).map_err(io::Error::other)
}

/// Saves the store and keeps `store.sshable.previous`: the file being replaced, or the new file
/// itself when `slots` changed, so a removed way in never survives there.
fn write_store(
    path: &Path,
    bytes: &[u8],
    slots: bool,
    expected: Option<[u8; 32]>,
) -> Result<(), StoreError> {
    let current = read_expected(path, expected)?;
    let previous = if slots {
        Some(bytes)
    } else {
        current.as_deref()
    };
    install_store(path, bytes, previous, expected)
}

fn install_store(
    path: &Path,
    bytes: &[u8],
    previous: Option<&[u8]>,
    expected: Option<[u8; 32]>,
) -> Result<(), StoreError> {
    write_atomic_checked(path, bytes, || {
        let check = || read_expected(path, expected).map(|_| ());
        if let Some(previous) = previous {
            write_atomic_checked(&sibling(path, ".previous"), previous, check)
        } else {
            check()
        }
    })
}

fn read_expected(path: &Path, expected: Option<[u8; 32]>) -> Result<Option<Vec<u8>>, StoreError> {
    match (expected, fs::read(path)) {
        (Some(expected), Ok(bytes)) if Sha256::digest(&bytes)[..] == expected => Ok(Some(bytes)),
        (None, Ok(_)) => Err(StoreError::Exists(path.to_owned())),
        (Some(_), Ok(_)) => Err(StoreError::Changed),
        (expected, Err(error)) if error.kind() == io::ErrorKind::NotFound => {
            expected.map_or(Ok(None), |_| Err(StoreError::Changed))
        }
        (_, Err(error)) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests;
