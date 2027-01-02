//! Security key confirmation for sensitive changes to a passwordless store.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rsauth::vault::OsRandom;
use rsauth::vault::prf::native;
use serde::Deserialize;

use crate::app::{App, Failure, failed, guard};
use crate::fido::{FidoError, RP_ID, StoreKey};
use crate::store::{Store, StoreError};

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum CredentialChange {
    AddPassword,
    EnrollKey,
    MakeRecoveryKey,
    RegisterProvider,
}

/// A single-use acknowledgment for the store version and action the person selected.
pub(super) struct CredentialGrant {
    change: CredentialChange,
    store: String,
    key: String,
    epoch: i64,
    until: Instant,
}

impl App {
    pub(super) fn authorize_store_change(
        &self,
        change: CredentialChange,
        pin: Option<&str>,
        device: Option<&str>,
    ) -> Result<(), Failure> {
        let (_attempt, (id, header, seen), cancel) = {
            let store = self.unlocked()?;
            if store.has_password() {
                return Err(Failure::message(
                    "Confirm this change with the store password.",
                ));
            }
            let cancel = self.request();
            (
                self.connections.track_key_request(&cancel)?,
                store.vault()?,
                cancel,
            )
        };
        let selected = self.security_keys.for_choice(device)?;
        let mut key = StoreKey::new(&selected, pin, &cancel);
        native::unlock(&mut key, &mut OsRandom, RP_ID, &header, seen)
            .map_err(|error| failed(key, error.into()))?;
        let store = self.unlocked()?;
        let (now, current, _) = store.vault()?;
        if cancel.load(Ordering::Acquire)
            || now != id
            || current.kid != header.kid
            || current.epoch != header.epoch
            || store.has_password()
        {
            return Err(FidoError::Cancelled.into());
        }
        *guard(&self.credential_grant) = Some(CredentialGrant {
            change,
            store: id,
            key: header.kid,
            epoch: header.epoch,
            until: Instant::now() + Duration::from_secs(60),
        });
        Ok(())
    }

    pub(super) fn require_store_change(
        &self,
        store: &Store,
        change: CredentialChange,
        consume: bool,
    ) -> Result<(), Failure> {
        if store.has_password() {
            return Ok(());
        }
        let (id, header, _) = store.vault()?;
        let mut grant = guard(&self.credential_grant);
        if grant.as_ref().is_some_and(|grant| {
            grant.change == change
                && grant.store == id
                && grant.key == header.kid
                && grant.epoch == header.epoch
                && grant.until > Instant::now()
        }) {
            if consume {
                grant.take();
            }
            return Ok(());
        }
        Err(StoreError::Invalid("Confirm this change with an existing store security key.").into())
    }
}
