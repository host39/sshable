//! Security key confirmation for sensitive changes to a passwordless store.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rsauth::vault::OsRandom;
use rsauth::vault::prf::native;
use serde::Deserialize;

use crate::app::{App, Failure, HostForm, failed, guard};
use crate::fido::{FidoError, RP_ID, StoreKey};
use crate::store::{HostKeyProof, Store, StoreError};

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum CredentialChange {
    AddPassword,
    EnrollKey,
    MakeRecoveryKey,
    RegisterProvider,
    TrustHostKeys(HostKeyScope),
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct HostKeyScope {
    id: String,
    address: String,
    port: u16,
    user: String,
    host_keys: Vec<String>,
}

impl HostKeyScope {
    pub(super) fn new(id: &str, form: &HostForm) -> Self {
        Self {
            id: id.to_owned(),
            address: form.address.clone(),
            port: form.port,
            user: form.user.clone(),
            host_keys: form.host_keys.clone(),
        }
    }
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
        let host_change = matches!(&change, CredentialChange::TrustHostKeys(_));
        let (_attempt, (id, header, seen), cancel) = {
            let store = self.unlocked()?;
            if store.has_password() && !host_change {
                return Err(Failure::message(
                    "Confirm this change with the store password.",
                ));
            }
            if let CredentialChange::TrustHostKeys(scope) = &change {
                store.body()?.host(&scope.id)?;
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
            || (store.has_password() && !host_change)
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
        if self.take_grant(store, &change, consume)? {
            return Ok(());
        }
        Err(StoreError::Invalid("Confirm this change with an existing store security key.").into())
    }

    pub(super) fn host_key_proof<'a>(
        &self,
        store: &Store,
        id: Option<&str>,
        form: &HostForm,
        password: Option<&'a str>,
    ) -> Result<HostKeyProof<'a>, Failure> {
        if let (None, Some(id)) = (password, id)
            && self.take_grant(
                store,
                &CredentialChange::TrustHostKeys(HostKeyScope::new(id, form)),
                true,
            )?
        {
            return Ok(HostKeyProof::SecurityKey);
        }
        Ok(HostKeyProof::Password(password))
    }

    fn take_grant(
        &self,
        store: &Store,
        change: &CredentialChange,
        consume: bool,
    ) -> Result<bool, Failure> {
        let mut grant = guard(&self.credential_grant);
        let Some(record) = grant.as_ref().filter(|record| &record.change == change) else {
            return Ok(false);
        };
        let (id, header, _) = store.vault()?;
        let valid = record.store == id
            && record.key == header.kid
            && record.epoch == header.epoch
            && record.until > Instant::now();
        if valid && consume {
            grant.take();
        }
        Ok(valid)
    }
}
