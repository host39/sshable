//! Rotate Store Key (#50, ADR-002): a new data key, wrapped again for every way in, and the body
//! encrypted again. Older copies of the store, and whoever read the data key from one, open
//! nothing saved later.
//!
//! The password and the touch of each security key come one after the other, so the new key waits
//! in the unlocked store, which wipes it on lock. The file changes once, at the end.

use rsauth::vault::prf::{Asserted, Target};
use rsauth::vault::{Keys, OsRandom, RecoveryKey, Secret, Slot, SlotKind, new_id};
use zeroize::Zeroizing;

use sha2::{Digest, Sha256};

use crate::store::file::{FORMAT, StoreFile};
use crate::store::{
    Open, RECOVERY_LABEL, SeenWarning, Store, StoreError, encode, password_slot, seal, write_store,
};

/// A rotation under way.
pub(super) struct Rotation {
    keys: Keys,
    /// Every way in when it started: a change since then stops it.
    before: Vec<Slot>,
    /// The ways in that the new key already has.
    slots: Vec<Slot>,
}

impl Rotation {
    /// The security keys still to touch.
    fn left(&self) -> impl Iterator<Item = &Slot> {
        self.before.iter().filter(|slot| {
            slot.kind == SlotKind::SecurityKey && self.slots.iter().all(|done| done.id != slot.id)
        })
    }
}

/// How far a rotation is. It is done once no security key is left.
pub struct Rotated {
    /// The names of the security keys still to touch.
    pub left: Vec<String>,
    /// The new recovery key when the store had one, to write down: the old one is not known here.
    pub recovery_key: Option<Zeroizing<String>>,
}

impl Store {
    /// Starts over with a new data key. Checks the password of a store that has one; without one,
    /// the touches prove the person. Finishes at once when there is no security key.
    pub fn rotate(&mut self, password: Option<&str>) -> Result<Rotated, StoreError> {
        let before = self.file.vault.slots.clone();
        let open = self.open.as_mut().ok_or(StoreError::Locked)?;
        open.rotation = None;
        let keys = Keys::generate(&mut OsRandom);
        let mut slots = Vec::new();
        if let Some(slot) = before.iter().find(|slot| slot.kind == SlotKind::Passphrase) {
            let password = password.ok_or(StoreError::WrongPassword)?;
            open.keys.confirm(slot, &Secret::Passphrase(password))?;
            let params = self.cost.params(&mut OsRandom);
            slots.push(password_slot(
                &keys, &self.cost, &slot.id, password, params,
            )?);
        }
        open.rotation = Some(Rotation {
            keys,
            before,
            slots,
        });
        tracing::info!("native.store.rotation-started");
        self.advance()
    }

    /// The store's header with only the security keys still to touch.
    pub(crate) fn rotation(&self) -> Result<Vec<Slot>, StoreError> {
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        let rotation = open.rotation.as_ref().ok_or_else(stale)?;
        Ok(rotation.left().cloned().collect())
    }

    /// Wraps the new key for the security key that answered, once its secret is proven to open the
    /// store today. Finishes after the last one.
    pub(crate) fn rotate_key(&mut self, asserted: &Asserted) -> Result<Rotated, StoreError> {
        let open = self.open.as_mut().ok_or(StoreError::Locked)?;
        let rotation = open.rotation.as_mut().ok_or_else(stale)?;
        let (slot, target) = rotation
            .left()
            .find_map(|slot| {
                let rp_id = slot.rp_id.as_deref()?;
                let targets = Target::slots(rp_id, std::slice::from_ref(slot)).ok()?;
                let target = targets.into_iter().next()?;
                (target.credential_id == asserted.credential_id).then(|| (slot.clone(), target))
            })
            .ok_or_else(stale)?;
        let secret = asserted.output.secret();
        open.keys.confirm(&slot, &secret)?;
        let rp_id = slot.rp_id.as_deref().ok_or(StoreError::Damaged)?;
        let fresh = rotation.keys.security_key(
            &mut OsRandom,
            &slot.id,
            &slot.label,
            &target,
            asserted.output.bytes(),
            rp_id,
        )?;
        rotation.slots.push(fresh);
        self.advance()
    }

    fn advance(&mut self) -> Result<Rotated, StoreError> {
        let open = self.open.as_ref().ok_or(StoreError::Locked)?;
        let rotation = open.rotation.as_ref().ok_or_else(stale)?;
        let left: Vec<String> = rotation
            .left()
            .map(|slot| {
                let named = open.body.security_keys.iter().find(|key| key.id == slot.id);
                named.map_or_else(|| slot.label.clone(), |key| key.name.clone())
            })
            .collect();
        let recovery_key = if left.is_empty() {
            self.finish_rotation()?
        } else {
            None
        };
        Ok(Rotated { left, recovery_key })
    }

    /// Writes the store under the new key, over the previous copy too.
    fn finish_rotation(&mut self) -> Result<Option<Zeroizing<String>>, StoreError> {
        let seen = self.checked_epoch(false)?;
        let open = self.open.as_mut().ok_or(StoreError::Locked)?;
        let Rotation {
            keys,
            before,
            mut slots,
        } = open.rotation.take().ok_or_else(stale)?;
        if before != self.file.vault.slots {
            return Err(stale());
        }
        let mut recovery_key = None;
        if before.iter().any(|slot| slot.kind == SlotKind::RecoveryKey) {
            let key = RecoveryKey::generate(&mut OsRandom);
            let id = new_id(&mut OsRandom);
            slots.push(keys.recovery(&mut OsRandom, &id, RECOVERY_LABEL, &key)?);
            recovery_key = Some(Zeroizing::new(key.format()));
        }
        let (_, vault) = keys.rotate(
            &mut OsRandom,
            &open.keys,
            &self.file.vault,
            slots,
            seen,
            None,
        )?;
        keys.check(&vault)?;
        let file = StoreFile {
            format: FORMAT.to_owned(),
            store: self.file.store.clone(),
            body: seal(&keys, &self.file.store, &vault, &open.body)?,
            vault,
        };
        let bytes = encode(&file)?;
        // Persist the newly accepted key before publishing a file under it. If the write fails,
        // an older key must not remain silently accepted after a restart.
        self.check_revision()?;
        let preserved = self
            .seen
            .replace(&file.store, file.vault.epoch, &file.vault.kid)
            .map_err(|error| {
                tracing::warn!(kind = ?error.kind(), "native.store.rotation.history-write-failed");
                StoreError::Invalid(
                    "SSHable could not save seen.json. The store key was not changed.",
                )
            })?;
        if let Err(error) = write_store(&self.path, &bytes, true, Some(self.revision)) {
            if self.check_revision().is_ok()
                && let Err(history_error) = self.seen.replace(
                    &self.file.store,
                    self.file.vault.epoch,
                    &self.file.vault.kid,
                )
            {
                tracing::warn!(kind = ?history_error.kind(), "native.store.rotation.history-restore-failed");
            }
            return Err(error);
        }
        self.file = file;
        self.revision = Sha256::digest(&bytes).into();
        self.reset_seen = false;
        if let Some(path) = preserved {
            self.seen_warning = Some(SeenWarning::Preserved(path));
        }
        // The old pages are unlocked before the new ones are locked, as in `Open::pin`.
        if let Some(mut old) = self.open.take() {
            let body = std::mem::take(&mut old.body);
            drop(old);
            self.open = Some(Open::new(keys, body));
        }
        self.remember();
        tracing::info!(epoch = self.file.vault.epoch, "native.store.rotated");
        Ok(recovery_key)
    }
}

fn stale() -> StoreError {
    StoreError::Invalid("The rotation stopped. Start it again.")
}
