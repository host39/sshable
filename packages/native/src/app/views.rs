//! What crosses to the web view (#19): forms in, summaries and failures out. Secrets only ever
//! come in, in a form; nothing sent out carries one.

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use ssh_key::HashAlg;
use zeroize::Zeroizing;

use crate::connect::{Ask, ConnectError, State};
use crate::control::ControlError;
use crate::fido::{FidoError, Resident};
use crate::scan::HostKey;
use crate::settings::{Settings, Shortcuts, WhileLocked};
use crate::store::{
    Change, Host, HostInput, KeyInput, KeySummary, KeyType, Rotated, SecretInput, Store,
    StoreError, fingerprint,
};

/// Whether there is a store file, and whether it is unlocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StoreState {
    /// No store yet: the window offers Create Store and Open Store.
    Missing,
    Locked,
    Unlocked,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub store: StoreState,
    /// The store file this machine uses.
    pub path: Option<PathBuf>,
    /// Why the store file could not be opened at start.
    pub problem: Option<String>,
    /// Live desktop lock capabilities on Linux.
    pub lock_triggers: Option<crate::triggers::LockAvailability>,
    pub settings_problem: Option<String>,
    pub seen_warning: Option<String>,
    pub startup_problem: Option<String>,
    pub previous_copy: Option<PreviousCopy>,
    pub using_previous_copy: bool,
    pub recovered_copy_notice: Option<String>,
    /// Empty unless unlocked: names and addresses are encrypted too.
    pub hosts: Vec<HostView>,
    pub keys: Vec<KeyView>,
    /// Whether the store opens with a password; false once only security keys are left.
    pub password: bool,
    /// Whether a recovery key opens the store.
    pub recovery_key: bool,
    /// The security keys that open the store (#15), by slot.
    pub security_keys: Vec<SecurityKeyView>,
    /// The sign-in that waits for a security key (#35). Not told while locked: it names a host.
    pub ask: Option<AskView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PreviousCopy {
    pub epoch: i64,
    pub modified: Option<u64>,
}

impl From<(i64, Option<u64>)> for PreviousCopy {
    fn from((epoch, modified): (i64, Option<u64>)) -> Self {
        Self { epoch, modified }
    }
}

/// A host that waits for its security key: a touch, or the PIN when `pin` says why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AskView {
    pub name: String,
    pub pin: Option<String>,
    pub(crate) choices: Vec<crate::fido::KeyChoice>,
}

impl From<Ask> for AskView {
    fn from(ask: Ask) -> Self {
        Self {
            name: ask.name,
            pin: ask.pin,
            choices: ask.choices,
        }
    }
}

/// An SSH key found on a security key, without its handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FoundKey {
    pub application: String,
    pub user: String,
    pub fingerprint: String,
}

impl From<&Resident> for FoundKey {
    fn from(found: &Resident) -> Self {
        Self {
            application: found.application.clone(),
            user: found.user.clone(),
            fingerprint: found.key.fingerprint(HashAlg::Sha256).to_string(),
        }
    }
}

/// A security key that opens the store. Its name is encrypted, so it is missing while locked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SecurityKeyView {
    pub id: String,
    pub name: Option<String>,
}

/// How far Rotate Store Key is: done once no security key is `left` to touch.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationView {
    pub left: Vec<String>,
    /// The new recovery key in place of the old one, shown once.
    pub recovery_key: Option<String>,
}

impl From<Rotated> for RotationView {
    fn from(rotated: Rotated) -> Self {
        Self {
            left: rotated.left,
            recovery_key: rotated.recovery_key.map(|key| key.as_str().to_owned()),
        }
    }
}

impl Status {
    pub(crate) fn missing(path: Option<PathBuf>, problem: Option<String>) -> Self {
        Self {
            store: StoreState::Missing,
            path,
            problem,
            lock_triggers: None,
            settings_problem: None,
            seen_warning: None,
            startup_problem: None,
            previous_copy: None,
            using_previous_copy: false,
            recovered_copy_notice: None,
            hosts: Vec::new(),
            keys: Vec::new(),
            password: false,
            recovery_key: false,
            security_keys: Vec::new(),
            ask: None,
        }
    }

    /// What `store` tells while locked: the ways in, without the names of the keys.
    pub(crate) fn locked(path: Option<PathBuf>, store: &Store) -> Self {
        Self {
            store: StoreState::Locked,
            seen_warning: store.seen_warning(),
            using_previous_copy: store.using_previous(),
            recovered_copy_notice: if store.restored_without_password() {
                Some(StoreError::RestoredPasswordFailed.to_string())
            } else {
                store.preserved_path().map(|path| {
                    format!(
                        "The previous copy was restored. The damaged file is at {}.",
                        path.display()
                    )
                })
            },
            password: store.has_password(),
            recovery_key: store.has_recovery_key(),
            security_keys: store
                .security_keys()
                .into_iter()
                .map(|(id, name)| SecurityKeyView { id, name })
                .collect(),
            ..Self::missing(path, None)
        }
    }
}

/// One row of the list: the host without its secrets, whether it is on, and its state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostView {
    pub id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub user: String,
    /// Whether a password is stored.
    pub password: bool,
    pub totp: bool,
    pub key: Option<String>,
    pub security_key: Option<String>,
    pub secrets: Vec<SecretView>,
    /// The pinned host keys with their fingerprints: public, and sent back unchanged on edit.
    pub host_keys: Vec<ScanView>,
    pub enabled: bool,
    pub row: Row,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SecretView {
    pub id: String,
    pub name: String,
}

impl HostView {
    pub(crate) fn new(host: &Host, enabled: bool, row: Row) -> Self {
        let summary = host.summary();
        let host_keys = host
            .host_keys
            .iter()
            .filter_map(|key| {
                fingerprint(key).map(|fingerprint| ScanView {
                    key: key.clone(),
                    fingerprint,
                })
            })
            .collect();
        let host = summary;
        Self {
            id: host.id,
            name: host.name,
            address: host.address,
            port: host.port,
            user: host.user,
            password: host.password,
            totp: host.totp,
            key: host.key,
            security_key: host.security_key,
            secrets: host
                .secrets
                .into_iter()
                .map(|(id, name)| SecretView { id, name })
                .collect(),
            host_keys,
            enabled,
            row,
        }
    }
}

/// The status a row shows (#18 has the words).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Row {
    /// Not enabled; `failure` is why the last attempt to turn it on failed.
    Off {
        failure: Option<String>,
    },
    Connecting,
    /// The sign-in waits for the person to touch the security key, or for its PIN.
    Touch,
    Pin,
    Connected,
    Reconnecting {
        reason: Option<String>,
    },
    /// The connection dropped while the store was locked.
    Locked,
    Failed {
        reason: String,
        retrying: bool,
    },
}

impl Row {
    /// `ask` is this host's request to the person, when it has one.
    pub(crate) fn new(state: Option<State>, failure: Option<String>, ask: Option<&Ask>) -> Self {
        if let Some(ask) = ask {
            return if ask.pin.is_some() {
                Self::Pin
            } else {
                Self::Touch
            };
        }
        match state {
            None => Self::Off { failure },
            Some(State::Connecting) => Self::Connecting,
            Some(State::Connected) => Self::Connected,
            Some(State::Reconnecting { reason }) => Self::Reconnecting { reason },
            Some(State::Locked) => Self::Locked,
            Some(State::Failed { reason, retrying }) => Self::Failed { reason, retrying },
        }
    }

    /// The row's status in Title Case, as the tray menu shows it.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Off { .. } => "Off",
            Self::Connecting => "Connecting",
            Self::Touch => "Touch Your Key",
            Self::Pin => "Enter PIN",
            Self::Connected => "Connected",
            Self::Reconnecting { .. } => "Reconnecting",
            Self::Locked => "Locked",
            Self::Failed { .. } => "Failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyView {
    pub id: String,
    pub name: String,
    /// `file`, `securityKey` or `pkcs11`.
    pub kind: &'static str,
    /// Ready for `authorized_keys`.
    pub public: String,
    pub fingerprint: String,
}

impl From<KeySummary> for KeyView {
    fn from(key: KeySummary) -> Self {
        Self {
            id: key.id,
            name: key.name,
            kind: match key.kind {
                KeyType::File => "file",
                KeyType::SecurityKey => "securityKey",
                KeyType::Pkcs11 => "pkcs11",
            },
            public: key.public,
            fingerprint: key.fingerprint,
        }
    }
}

/// A host key the server offered, for the form to accept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScanView {
    pub key: String,
    pub fingerprint: String,
}

impl From<HostKey> for ScanView {
    fn from(key: HostKey) -> Self {
        Self {
            key: key.key,
            fingerprint: key.fingerprint,
        }
    }
}

/// The host form. Secrets are sent as keep, clear or set, never shown back.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostForm {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub password: SecretChange,
    /// A base32 secret or an `otpauth://totp/` URI.
    pub totp: SecretChange,
    pub key: Option<String>,
    pub security_key: Option<String>,
    /// Every quick secret the host keeps; one left out is removed.
    pub secrets: Vec<SecretForm>,
    /// The accepted host keys as OpenSSH public keys.
    pub host_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(tag = "action", content = "value", rename_all = "camelCase")]
pub enum SecretChange {
    Keep,
    Clear,
    Set(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretForm {
    pub id: Option<String>,
    pub name: String,
    /// `None` keeps the stored value.
    pub value: Option<String>,
}

impl HostForm {
    pub(crate) fn input(self) -> HostInput {
        HostInput {
            name: self.name,
            address: self.address,
            port: self.port,
            user: self.user,
            password: self.password.change(),
            totp: self.totp.change(),
            key: self.key,
            security_key: self.security_key,
            secrets: self
                .secrets
                .into_iter()
                .map(|secret| SecretInput {
                    id: secret.id,
                    name: secret.name,
                    value: secret.value.map(Zeroizing::new),
                })
                .collect(),
            host_keys: self.host_keys,
        }
    }
}

impl SecretChange {
    fn change(self) -> Change<Zeroizing<String>> {
        match self {
            Self::Keep => Change::Keep,
            Self::Clear => Change::Clear,
            Self::Set(value) => Change::Set(Zeroizing::new(value)),
        }
    }
}

/// The key form: generate a key or name a PKCS#11 token key. Key files are imported through
/// a file picker in Rust instead, so a private key never passes through the web view.
#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum KeyForm {
    Generate {
        name: String,
    },
    Pkcs11 {
        name: String,
        provider: String,
        public: String,
        pin: Option<String>,
    },
}

impl KeyForm {
    pub(crate) fn input(self) -> KeyInput {
        match self {
            Self::Generate { name } => KeyInput::Generate { name },
            Self::Pkcs11 {
                name,
                provider,
                public,
                pin,
            } => KeyInput::Pkcs11 {
                name,
                provider,
                public,
                pin: pin.map(Zeroizing::new),
            },
        }
    }
}

/// The settings the window changes. The store's path changes through Open Store, and the
/// enabled hosts through their toggles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsForm {
    pub control_path: String,
    pub while_locked: WhileLocked,
    pub idle_lock_minutes: u32,
    pub shortcuts: Shortcuts,
    pub clipboard_seconds: u32,
    /// Why the shortcuts could not be set up, or what the person has to do instead. Only sent
    /// out.
    #[serde(default, skip_deserializing)]
    pub shortcut_note: Option<String>,
}

impl SettingsForm {
    pub(crate) fn new(settings: &Settings, shortcut_note: Option<String>) -> Self {
        Self {
            control_path: settings.control_path.pattern().to_owned(),
            while_locked: settings.while_locked,
            idle_lock_minutes: settings.idle_lock_minutes,
            shortcuts: settings.shortcuts.clone(),
            clipboard_seconds: settings.clipboard_seconds,
            shortcut_note,
        }
    }
}

/// The quick secret picker (#26): the names of the connected hosts' secrets, never a value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickerView {
    /// While locked the picker lists nothing; the shortcut opens the window to unlock instead.
    pub locked: bool,
    pub hosts: Vec<PickerHost>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PickerHost {
    pub id: String,
    pub name: String,
    pub secrets: Vec<SecretView>,
}

/// What the repeat shortcut did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repeat {
    Copied,
    /// The store is locked or missing: the window opens to unlock it.
    Locked,
    /// Nothing picked since the last lock, or its host is no longer connected.
    Nothing,
}

/// The tray's view of the hosts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayView {
    /// While locked the tray lists no hosts: their names are encrypted.
    pub locked: bool,
    pub hosts: Vec<TrayHost>,
    pub glance: Glance,
    /// Whether a sign-in waits for a security key, which the window has to show.
    pub asks: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayHost {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// The row's status in Title Case.
    pub status: &'static str,
}

impl TrayHost {
    pub(crate) fn new(id: String, name: String, enabled: bool, row: &Row) -> Self {
        Self {
            id,
            name,
            enabled,
            status: row.label(),
        }
    }
}

/// How the enabled hosts are doing, for the tray icon at a glance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glance {
    /// No host is connected and none failed.
    Idle,
    /// At least one host is connected and none failed.
    Connected,
    /// At least one enabled host failed or waits to reconnect.
    Failed,
}

impl Glance {
    pub(crate) fn new(states: &[Option<State>]) -> Self {
        let failed = states.iter().flatten().any(|state| {
            matches!(
                state,
                State::Failed { .. } | State::Reconnecting { .. } | State::Locked
            )
        });
        if failed {
            Self::Failed
        } else if states
            .iter()
            .flatten()
            .any(|state| *state == State::Connected)
        {
            Self::Connected
        } else {
            Self::Idle
        }
    }
}

/// A failed command, for the person. `kind` is `rollback` when Open Anyway may help and `pin`
/// when the security key wants its PIN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub kind: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

impl Failure {
    pub fn message(message: impl Into<String>) -> Self {
        Self {
            kind: "error",
            message: message.into(),
            device: None,
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl From<StoreError> for Failure {
    fn from(error: StoreError) -> Self {
        Self {
            kind: if matches!(
                error,
                StoreError::Rollback | StoreError::StoreKeyChanged | StoreError::SeenUnavailable
            ) {
                "rollback"
            } else if matches!(error, StoreError::Damaged | StoreError::Format) {
                "damaged"
            } else {
                "error"
            },
            message: error.to_string(),
            device: None,
        }
    }
}

impl From<FidoError> for Failure {
    fn from(error: FidoError) -> Self {
        Self {
            kind: match error {
                FidoError::Several | FidoError::SelectionLost => "choose-key",
                _ if error.wants_pin() => "pin",
                _ => "error",
            },
            message: error.to_string(),
            device: error.pin_device().map(str::to_owned),
        }
    }
}

impl From<ConnectError> for Failure {
    fn from(error: ConnectError) -> Self {
        Self::message(error.to_string())
    }
}

impl From<ControlError> for Failure {
    fn from(error: ControlError) -> Self {
        Self::message(error.to_string())
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::message(format!("A file could not be used: {error}"))
    }
}

impl std::error::Error for Failure {}
