//! SSH keys in the store body (#16, ADR-001): imported OpenSSH key files (FIDO2 `sk-*` handle
//! files too), keys SSHable generates, and PKCS#11 tokens. Hosts pick one by id, so one key can
//! serve several hosts.

use std::fmt;

use rsauth::vault::Random;
use serde::{Deserialize, Serialize};
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};
use zeroize::{Zeroize, Zeroizing};

use crate::store::body::Body;
use crate::store::error::StoreError;
use crate::store::host::{name, normalize};

/// A stored key. Private: never logged; lists get a [`KeySummary`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Key {
    pub id: String,
    pub name: String,
    pub kind: KeyKind,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum KeyKind {
    /// An OpenSSH private key file as imported or generated, encrypted or not. For a FIDO2 key it
    /// is the handle file (`id_*_sk`); the private part stays on the device.
    Openssh {
        private: String,
        /// Decrypts `private` in memory when the agent needs the key; never given to `ssh`.
        passphrase: Option<String>,
    },
    /// A PIV or PKCS#11 token: `ssh` signs through `provider` (`PKCS11Provider`).
    Pkcs11 {
        provider: String,
        /// The token key's OpenSSH public key, which picks it among the token's keys.
        public: String,
        /// Given to the askpass prompt `Enter PIN for`; asked in the window when not stored.
        pin: Option<String>,
    },
}

/// What the form adds.
#[derive(Clone)]
pub enum KeyInput {
    /// The contents of a private key file and its passphrase, when it has one.
    Import {
        name: String,
        private: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
    },
    /// A new Ed25519 key; its public key is shown to copy to the server.
    Generate { name: String },
    Pkcs11 {
        name: String,
        provider: String,
        public: String,
        pin: Option<Zeroizing<String>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    /// A private key held in the store.
    File,
    /// A FIDO2 key (`sk-*`): the store holds its handle, the device signs.
    SecurityKey,
    Pkcs11,
}

/// A key for lists and the form: no private key, passphrase or PIN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySummary {
    pub id: String,
    pub name: String,
    pub kind: KeyType,
    /// `<algorithm> <base64> <name>`, ready for `authorized_keys`.
    pub public: String,
    /// The SHA-256 fingerprint, as `ssh` prints it.
    pub fingerprint: String,
}

impl fmt::Debug for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Key")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for KeyInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("KeyInput").finish_non_exhaustive()
    }
}

impl Key {
    /// Checks the input and builds the key. An imported key that has a passphrase must open with
    /// it; one without drops a passphrase given anyway. DSA keys are refused (OpenSSH 10).
    pub(crate) fn new(
        id: String,
        input: &KeyInput,
        random: &mut dyn Random,
    ) -> Result<Self, StoreError> {
        let (key_name, kind) = match input {
            KeyInput::Import {
                name: key_name,
                private,
                passphrase,
            } => {
                let key = PrivateKey::from_openssh(private.trim())
                    .map_err(|_| StoreError::Invalid("This file is not an OpenSSH private key."))?;
                if matches!(key.algorithm(), Algorithm::Dsa) {
                    return Err(StoreError::Invalid("DSA keys are not supported."));
                }
                let passphrase = if key.is_encrypted() {
                    let passphrase = passphrase
                        .as_ref()
                        .ok_or(StoreError::Invalid("This key needs its passphrase."))?;
                    key.decrypt(passphrase.as_bytes()).map_err(|_| {
                        StoreError::Invalid("The passphrase does not open this key.")
                    })?;
                    Some(passphrase.to_string())
                } else {
                    None
                };
                let private = key
                    .to_openssh(LineEnding::LF)
                    .map_err(|_| StoreError::Invalid("This key cannot be stored."))?;
                (
                    key_name,
                    KeyKind::Openssh {
                        private: private.to_string(),
                        passphrase,
                    },
                )
            }
            KeyInput::Generate { name: key_name } => {
                let mut seed = Zeroizing::new([0u8; Ed25519PrivateKey::BYTE_SIZE]);
                random.fill(&mut *seed);
                let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
                key.set_comment(key_name.trim());
                let private = key
                    .to_openssh(LineEnding::LF)
                    .map_err(|_| StoreError::Invalid("The key cannot be generated."))?;
                (
                    key_name,
                    KeyKind::Openssh {
                        private: private.to_string(),
                        passphrase: None,
                    },
                )
            }
            KeyInput::Pkcs11 {
                name: key_name,
                provider,
                public,
                pin,
            } => {
                let provider = provider.trim();
                // Given to `ssh -o PKCS11Provider=`, which splits on spaces and quotes.
                if !provider.starts_with('/')
                    || provider
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\''))
                {
                    return Err(StoreError::Invalid(
                        "The PKCS#11 provider must be an absolute path without spaces or quotes.",
                    ));
                }
                let public = normalize(public).ok_or(StoreError::Invalid(
                    "The token's public key is not an OpenSSH public key.",
                ))?;
                if pin.as_ref().is_some_and(|pin| pin.is_empty()) {
                    return Err(StoreError::Invalid("The PIN is empty."));
                }
                (
                    key_name,
                    KeyKind::Pkcs11 {
                        provider: provider.to_owned(),
                        public,
                        pin: pin.as_ref().map(|pin| pin.to_string()),
                    },
                )
            }
        };
        Ok(Self {
            id,
            name: name(key_name, "The key needs a name.")?,
            kind,
        })
    }

    /// Whether the key signs on a FIDO2 device (`sk-*`).
    pub(crate) fn is_security_key(&self) -> bool {
        self.summary()
            .is_ok_and(|summary| summary.kind == KeyType::SecurityKey)
    }

    pub fn summary(&self) -> Result<KeySummary, StoreError> {
        let (kind, mut public) = match &self.kind {
            KeyKind::Openssh { private, .. } => {
                let key = PrivateKey::from_openssh(private).map_err(|_| StoreError::Damaged)?;
                let kind = if matches!(
                    key.algorithm(),
                    Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
                ) {
                    KeyType::SecurityKey
                } else {
                    KeyType::File
                };
                (kind, key.public_key().clone())
            }
            KeyKind::Pkcs11 { public, .. } => (
                KeyType::Pkcs11,
                PublicKey::from_openssh(public).map_err(|_| StoreError::Damaged)?,
            ),
        };
        public.set_comment(self.name.as_str());
        Ok(KeySummary {
            id: self.id.clone(),
            name: self.name.clone(),
            kind,
            fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
            public: public.to_openssh().map_err(|_| StoreError::Damaged)?,
        })
    }
}

impl Body {
    pub fn keys(&self) -> Result<Vec<KeySummary>, StoreError> {
        self.keys.iter().map(Key::summary).collect()
    }

    pub(crate) fn add_key(&mut self, key: Key) -> Result<(), StoreError> {
        if self.keys.iter().any(|stored| stored.name == key.name) {
            return Err(StoreError::Invalid("Another key already has this name."));
        }
        self.keys.push(key);
        Ok(())
    }

    /// Removes a key no host uses.
    pub(crate) fn remove_key(&mut self, id: &str) -> Result<(), StoreError> {
        let index = self
            .keys
            .iter()
            .position(|key| key.id == id)
            .ok_or(StoreError::NotFound)?;
        if self.hosts.iter().any(|host| {
            [&host.key, &host.security_key]
                .iter()
                .any(|key| key.as_deref() == Some(id))
        }) {
            return Err(StoreError::InUse);
        }
        self.keys.remove(index).zeroize();
        Ok(())
    }
}
