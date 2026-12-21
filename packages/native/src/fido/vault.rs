//! RSAuth's `Authenticator` on the connected security keys (RSAuth ADR-012): WebAuthn options in,
//! the credential's JSON out, with the salts hashed as browsers hash them.

use std::sync::atomic::AtomicBool;

use rsauth::vault::encoding;
use rsauth::vault::prf::native::{Authenticator, hmac_salt};
use rsauth::vault::prf::{Attachment, CreationOptions, RequestOptions, Setup};
use rsauth::vault::{Slot, VaultError};
use serde_json::{Value, json};

use crate::fido::client::Party;
use crate::fido::{FidoError, SecurityKeys, Wanted};

/// The relying party of every store credential (ADR-002): the same on every machine, and no
/// website can ask for it.
pub(crate) const RP_ID: &str = "sshable.localhost";
const NAME: &str = "SSHable";

/// What a new credential of the store `id` is for. Refuses keys that already hold one of `slots`.
pub(crate) fn setup(id: &str, slots: &[Slot]) -> Setup {
    Setup::new(RP_ID, NAME, id, "SSHable store")
        .attachment(Attachment::SecurityKey)
        .exclude(slots)
}

/// The security keys for one enrollment or unlock.
pub(crate) struct StoreKey<'a> {
    keys: &'a SecurityKeys,
    pin: Option<&'a str>,
    cancel: &'a AtomicBool,
    /// Why the last ceremony failed: `VaultError` carries only its text.
    error: Option<FidoError>,
}

impl<'a> StoreKey<'a> {
    pub fn new(keys: &'a SecurityKeys, pin: Option<&'a str>, cancel: &'a AtomicBool) -> Self {
        Self {
            keys,
            pin,
            cancel,
            error: None,
        }
    }

    pub fn error(self) -> Option<FidoError> {
        self.error
    }

    fn fail(&mut self, error: FidoError) -> VaultError {
        let message = error.to_string();
        self.error = Some(error);
        VaultError::Authenticator(message)
    }
}

impl Authenticator for StoreKey<'_> {
    /// Returns no output: the assertion RSAuth asks for next gives it.
    fn create(&mut self, options: &CreationOptions) -> Result<Value, VaultError> {
        let user = encoding::decode(&options.user.id, "user.id")?;
        let existing = options
            .exclude_credentials
            .iter()
            .map(|credential| encoding::decode(&credential.id, "excludeCredentials"))
            .collect::<Result<Vec<_>, _>>()?;
        let algorithms: Vec<i64> = options
            .pub_key_cred_params
            .iter()
            .map(|parameters| parameters.alg)
            .collect();
        let party = Party {
            rp_id: &options.rp.id,
            rp_name: &options.rp.name,
            user: &user,
            user_name: &options.user.name,
            algorithms: &algorithms,
        };
        let id = self
            .keys
            .create(&party, &existing, self.pin, self.cancel)
            .map_err(|error| self.fail(error))?;
        Ok(credential(&id, json!({ "prf": { "enabled": true } })))
    }

    fn get(&mut self, options: &RequestOptions) -> Result<Value, VaultError> {
        let wanted = options
            .allow_credentials
            .iter()
            .filter_map(|credential| {
                let salt = options
                    .extensions
                    .prf
                    .eval_by_credential
                    .get(&credential.id)?;
                Some((&credential.id, &salt.first))
            })
            .map(|(id, salt)| {
                Ok(Wanted {
                    credential: encoding::decode(id, "allowCredentials")?,
                    salt: hmac_salt(&encoding::decode(salt, "prf")?),
                })
            })
            .collect::<Result<Vec<_>, VaultError>>()?;
        let (id, output) = self
            .keys
            .evaluate(&options.rp_id, &wanted, self.pin, self.cancel)
            .map_err(|error| self.fail(error))?;
        // RSAuth wipes this text once it has read it.
        let output = encoding::encode(&*output);
        Ok(credential(
            &id,
            json!({ "prf": { "results": { "first": output } } }),
        ))
    }
}

fn credential(id: &[u8], results: Value) -> Value {
    let id = encoding::encode(id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "clientExtensionResults": results,
    })
}
