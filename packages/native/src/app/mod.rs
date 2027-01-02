//! The window's backend (#19): one [`App`] holds the settings, the store and the connections, and
//! answers the commands the web app invokes (`commands.rs`) and the tray (`apps/dca`). Views
//! sent to the web view carry no secret: hosts and keys go out as summaries.

mod authorization;
mod commands;
mod views;

pub use crate::app::commands::{PICKER, dismiss, handler, pick, repeat};
pub use crate::app::views::{
    AskView, Failure, FoundKey, Glance, HostForm, HostView, KeyForm, KeyView, PickerHost,
    PickerView, Repeat, RotationView, Row, ScanView, SecretChange, SecretForm, SecretView,
    SecurityKeyView, SettingsForm, Status, StoreState, TrayHost, TrayView,
};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use rsauth::vault::OsRandom;
use rsauth::vault::prf::native::{self, Authenticator};
use rsauth::vault::prf::{Target, request_options, split};
use ssh_key::LineEnding;
use zeroize::Zeroizing;

use crate::app::authorization::{CredentialChange, CredentialGrant};
use crate::clipboard::{Board, Clipboard};
use crate::connect::{ConnectError, Connections, Login, State};
use crate::control::{ControlPath, Target as SocketTarget};
use crate::fido::{FidoError, Finder, KeyChoice, RP_ID, Resident, SecurityKeys, StoreKey, setup};
use crate::scan::scan;
use crate::settings::{Settings, Shortcuts, WhileLocked};
use crate::store::{Cost, HostEdit, KeyInput, Seen, Store, StoreError};

/// Sets up the global shortcuts of quick secrets (`apps/dca`): `Err` says why they do not work
/// or what the person has to do instead, for the settings page.
pub type Bind = Box<dyn Fn(&Shortcuts) -> Result<(), String> + Send + Sync>;

/// The largest key file Import Key reads: an RSA 16384 key file is about 13 KiB.
const KEY_FILE_LIMIT: u64 = 64 * 1024;

/// Where the app keeps its files: the settings, the seen epochs, the runtime folder of its
/// sockets, and its own binary for the askpass helper (ADR-001).
pub struct Paths {
    pub settings: PathBuf,
    pub seen: PathBuf,
    pub runtime: PathBuf,
    pub helper: PathBuf,
}

/// The store as the window sees it: none yet, or open (locked or not).
type Shared = Arc<Mutex<Option<Store>>>;

/// A setup failure the native window can report before application state exists.
pub(crate) struct StartupProblem(pub Failure);

pub struct App {
    settings_path: PathBuf,
    settings: Mutex<Settings>,
    settings_problem: Option<String>,
    store: Shared,
    seen: PathBuf,
    cost: Cost,
    connections: Connections,
    /// Why the store file could not be opened at start, shown on the first screen.
    problem: Mutex<Option<String>>,
    /// The last failure of each host that is off, shown on its row until it is turned on again.
    failures: Mutex<HashMap<String, String>>,
    clipboard: Clipboard,
    /// The host and secret ids of the last quick secret picked, for the repeat shortcut. Never
    /// the value: repeat reads it from the unlocked store again.
    last: Mutex<Option<(String, String)>>,
    security_keys: Arc<SecurityKeys>,
    /// The resident SSH keys last read from a security key, to pick from (#35).
    found: Mutex<Vec<Resident>>,
    /// Set to stop the security key request that runs; each request brings its own.
    request: Mutex<Arc<AtomicBool>>,
    credential_grant: Mutex<Option<CredentialGrant>>,
    bind: OnceLock<Bind>,
    shortcut_note: Mutex<Option<String>>,
}

impl App {
    /// The default paths (`folders`), or `None` when `HOME` or `XDG_RUNTIME_DIR` is missing.
    pub fn paths() -> Option<Paths> {
        Some(Paths {
            settings: Settings::path()?,
            seen: Seen::path()?,
            runtime: Connections::runtime()?,
            helper: std::env::current_exe().ok()?,
        })
    }

    /// Loads the settings, opens the store file locked when there is one, and starts the
    /// connections, which read sign-ins from the unlocked store. Quick secrets go to `board`;
    /// security keys come from `finder`.
    pub fn new(
        paths: Paths,
        cost: Cost,
        board: Box<dyn Board>,
        finder: Box<dyn Finder>,
    ) -> Result<Self, Failure> {
        let (settings, settings_problem) = Settings::load(&paths.settings)?;
        let store: Shared = Arc::new(Mutex::new(None));
        let reading = Arc::clone(&store);
        let security_keys = Arc::new(SecurityKeys::new(finder));
        let connections = Connections::new(
            &paths.runtime,
            paths.helper,
            Arc::clone(&security_keys),
            move |id| login(&reading, id),
        )?;
        let app = Self {
            settings_path: paths.settings,
            settings: Mutex::new(settings),
            settings_problem,
            store,
            seen: paths.seen,
            cost,
            connections,
            problem: Mutex::new(None),
            failures: Mutex::new(HashMap::new()),
            clipboard: Clipboard::new(board),
            last: Mutex::new(None),
            security_keys,
            found: Mutex::default(),
            request: Mutex::new(Arc::default()),
            credential_grant: Mutex::default(),
            bind: OnceLock::new(),
            shortcut_note: Mutex::new(None),
        };
        if let Some(path) = app.settings().store_path()
            && path.exists()
        {
            match Store::open(&path, Seen::new(&app.seen), app.cost) {
                Ok(opened) => *app.store() = Some(opened),
                Err(error) => {
                    tracing::warn!(error = %error, "native.app.store.open-failed");
                    *guard(&app.problem) = Some(error.to_string());
                }
            }
        }
        Ok(app)
    }

    /// Everything the window shows.
    pub fn status(&self) -> Status {
        let path = self.settings().store_path();
        // Views are taken under the store's lock, which is released before the connections are
        // asked: their workers read sign-ins under the same lock.
        let mut status = {
            let store = self.store();
            let Some(opened) = store.as_ref() else {
                let previous_copy = path
                    .as_deref()
                    .and_then(Store::previous_info)
                    .map(Into::into);
                return Status {
                    settings_problem: self.settings_problem.clone(),
                    previous_copy,
                    ..Status::missing(path, guard(&self.problem).clone())
                };
            };
            let Ok(body) = opened.body() else {
                let previous_copy = path
                    .as_deref()
                    .and_then(Store::previous_info)
                    .map(Into::into);
                return Status {
                    settings_problem: self.settings_problem.clone(),
                    previous_copy,
                    ..Status::locked(path, opened)
                };
            };
            Status {
                store: StoreState::Unlocked,
                settings_problem: self.settings_problem.clone(),
                hosts: body
                    .hosts
                    .iter()
                    .map(|host| HostView::new(host, false, Row::Off { failure: None }))
                    .collect(),
                keys: body
                    .keys()
                    .unwrap_or_default()
                    .into_iter()
                    .map(KeyView::from)
                    .collect(),
                ..Status::locked(path, opened)
            }
        };
        let enabled = self.settings().enabled;
        let failures = guard(&self.failures).clone();
        let ask = self.connections.ask();
        for host in &mut status.hosts {
            host.enabled = enabled.contains(&host.id);
            host.row = Row::new(
                self.connections.state(&host.id),
                failures.get(&host.id).cloned(),
                ask.as_ref().filter(|ask| ask.host == host.id),
            );
        }
        status.ask = ask.map(AskView::from);
        status
    }

    /// What the tray shows: every host with its state while unlocked, and how the enabled
    /// hosts are doing either way.
    pub fn tray(&self) -> TrayView {
        let enabled = self.settings().enabled;
        let states: Vec<Option<State>> = enabled
            .iter()
            .map(|id| self.connections.state(id))
            .collect();
        let hosts = {
            let store = self.store();
            store
                .as_ref()
                .and_then(|opened| opened.body().ok())
                .map(|body| body.hosts())
        };
        let locked = hosts.is_none();
        let ask = self.connections.ask().filter(|_| !locked);
        let hosts = hosts
            .unwrap_or_default()
            .into_iter()
            .map(|host| {
                let asked = ask.as_ref().filter(|ask| ask.host == host.id);
                let row = Row::new(self.connections.state(&host.id), None, asked);
                TrayHost::new(host.id.clone(), host.name, enabled.contains(&host.id), &row)
            })
            .collect();
        TrayView {
            locked,
            hosts,
            glance: Glance::new(&states),
            asks: ask.is_some(),
        }
    }

    /// Creates a new store at the configured path and leaves it unlocked.
    pub fn create(&self, password: &str) -> Result<(), Failure> {
        let path = self.store_path()?;
        let mut store = self.store();
        if store.is_some() {
            return Err(Failure::message("A store is already open."));
        }
        *store = Some(Store::create(
            &path,
            Seen::new(&self.seen),
            self.cost,
            password,
        )?);
        *guard(&self.problem) = None;
        self.connections.resume(&self.settings().control_path);
        Ok(())
    }

    /// Unlocks the store; the caller then turns the [`App::waiting`] hosts back on. `anyway`
    /// accepts this copy after successful authentication (Open Anyway, ADR-002).
    pub fn unlock(&self, password: &str, anyway: bool) -> Result<(), Failure> {
        let mut store = self.store();
        let opened = store.as_mut().ok_or(StoreError::Locked)?;
        self.refresh_for_unlock(opened)?;
        opened.unlock_loaded(password, anyway)?;
        self.connections.resume(&self.settings().control_path);
        Ok(())
    }

    /// Unlocks with a connected security key (#15), like [`App::unlock`]. Blocks until the person
    /// touched it; the store stays free meanwhile, so the window and the lock triggers go on.
    pub fn unlock_with_key(
        &self,
        pin: Option<&str>,
        anyway: bool,
        device: Option<&str>,
    ) -> Result<(), Failure> {
        let (_attempt, (_, header, seen), cancel) = {
            let mut store = self.store();
            let opened = store.as_mut().ok_or(StoreError::Locked)?;
            self.refresh_for_unlock(opened)?;
            let cancel = self.request();
            (
                self.connections.track_key_request(&cancel)?,
                opened.vault_for_unlock(anyway)?,
                cancel,
            )
        };
        let selected = self.security_keys.for_choice(device)?;
        let mut key = StoreKey::new(&selected, pin, &cancel);
        let unlocked = native::unlock(&mut key, &mut OsRandom, RP_ID, &header, seen);
        let (keys, _) = unlocked.map_err(|error| failed(key, error.into()))?;
        let mut store = self.store();
        if cancel.load(Ordering::Acquire) {
            return Err(FidoError::Cancelled.into());
        }
        store
            .as_mut()
            .ok_or(StoreError::Locked)?
            .unlock_with(keys, anyway)?;
        self.connections.resume(&self.settings().control_path);
        Ok(())
    }

    /// Lets the chosen security key open the store, as `name`, after checking the password
    /// of a store that has one. The person touches it three times: for the new credential, for its
    /// secret, and to prove that the secret opens the store.
    pub fn add_security_key(
        &self,
        name: &str,
        password: Option<&str>,
        pin: Option<&str>,
        device: Option<&str>,
    ) -> Result<(), Failure> {
        let (_attempt, keys, (id, header, _), label, cancel) = {
            let store = self.store();
            let opened = store.as_ref().ok_or(StoreError::Locked)?;
            let label = opened.security_key_label(name)?;
            opened.confirm(password)?;
            self.require_store_change(opened, CredentialChange::EnrollKey, false)?;
            let cancel = self.request();
            let attempt = self.connections.track_key_request(&cancel)?;
            (attempt, opened.data_key()?, opened.vault()?, label, cancel)
        };
        let selected = self.security_keys.for_choice(device)?;
        let mut key = StoreKey::new(&selected, pin, &cancel);
        let setup = setup(&id, &header.slots);
        let enrolled = native::enroll(&mut key, &mut OsRandom, &keys, &setup, &label);
        let slot = enrolled.map_err(|error| failed(key, error.into()))?;
        let mut store = self.unlocked()?;
        // Another store, or this one rotated meanwhile, has another key, which this slot does not
        // wrap.
        let (now, vault, _) = store.vault()?;
        if cancel.load(Ordering::Acquire) || now != id || vault.kid != header.kid {
            return Err(FidoError::Cancelled.into());
        }
        self.require_store_change(&store, CredentialChange::EnrollKey, true)?;
        Ok(store.add_security_key(slot, name)?)
    }

    pub fn remove_security_key(&self, id: &str) -> Result<(), Failure> {
        Ok(self.unlocked()?.remove_security_key(id)?)
    }

    /// Rotate Store Key (#50): the password first, then [`App::rotate_key`] for each security key.
    pub fn rotate(&self, password: Option<&str>) -> Result<RotationView, Failure> {
        Ok(self.unlocked()?.rotate(password)?.into())
    }

    /// Lets the connected security key open the store's new key. Blocks until it was touched.
    pub fn rotate_key(
        &self,
        pin: Option<&str>,
        device: Option<&str>,
    ) -> Result<RotationView, Failure> {
        let (_attempt, left, cancel) = {
            let store = self.unlocked()?;
            let cancel = self.request();
            (
                self.connections.track_key_request(&cancel)?,
                store.rotation()?,
                cancel,
            )
        };
        let selected = self.security_keys.for_choice(device)?;
        let mut key = StoreKey::new(&selected, pin, &cancel);
        let touched = Target::slots(RP_ID, &left)
            .and_then(|targets| request_options(&mut OsRandom, RP_ID, &targets))
            .and_then(|options| key.get(&options))
            .and_then(|credential| split(credential)?.1.asserted());
        let asserted = touched.map_err(|error| failed(key, error.into()))?;
        let mut store = self.unlocked()?;
        if cancel.load(Ordering::Acquire) {
            return Err(FidoError::Cancelled.into());
        }
        Ok(store.rotate_key(&asserted)?.into())
    }

    /// Stops the security key request that waits for a touch.
    pub fn cancel_request(&self) {
        guard(&self.request).store(true, Ordering::Release);
    }

    /// Starts a security key request, stopping the one before it.
    fn request(&self) -> Arc<AtomicBool> {
        let fresh = Arc::new(AtomicBool::new(false));
        let before = std::mem::replace(&mut *guard(&self.request), Arc::clone(&fresh));
        before.store(true, Ordering::Release);
        fresh
    }

    /// Gives the PIN to the host sign-in that asks for it (#35).
    pub fn answer_ask(&self, pin: Zeroizing<String>) {
        self.connections.answer(pin);
    }

    pub(crate) fn choose_sign_in_key(&self, id: String) {
        self.connections.choose_key(id);
    }

    /// Stops the host sign-in that waits for a security key.
    pub fn refuse_ask(&self) {
        self.connections.refuse();
    }

    pub(crate) fn security_key_choices(&self) -> Result<Vec<KeyChoice>, Failure> {
        let cancel = self.request();
        let _attempt = self.connections.track_key_request(&cancel)?;
        Ok(self.security_keys.choices(&cancel)?)
    }

    /// Reads the resident SSH keys of the chosen device and keeps them to pick from.
    pub fn find_keys(
        &self,
        pin: Option<&str>,
        device: Option<&str>,
    ) -> Result<Vec<FoundKey>, Failure> {
        drop(self.unlocked()?);
        let cancel = self.request();
        let found = self
            .security_keys
            .for_choice(device)?
            .residents(pin, &cancel)?;
        let views = found.iter().map(FoundKey::from).collect();
        // Held until they are kept, so a lock comes before the check or clears them after.
        let _store = self.unlocked()?;
        if cancel.load(Ordering::Acquire) {
            return Err(FidoError::Cancelled.into());
        }
        *guard(&self.found) = found;
        Ok(views)
    }

    /// Stores the found key with this fingerprint as `name`.
    pub fn add_found_key(&self, name: String, fingerprint: &str) -> Result<KeyView, Failure> {
        let private = guard(&self.found)
            .iter()
            .find(|found| FoundKey::from(*found).fingerprint == fingerprint)
            .and_then(|found| found.key.to_openssh(LineEnding::LF).ok())
            .ok_or(StoreError::NotFound)?;
        self.add_input(
            &KeyInput::Import {
                name,
                private,
                passphrase: None,
            },
            None,
        )
    }

    /// Wipes the store from memory. Live connections follow `whileLocked` (#14): kept by
    /// default, since the person may be using them, or all closed. Enabled hosts stay enabled
    /// and come back after the unlock.
    pub fn lock(&self) {
        {
            let mut store = self.store();
            self.cancel_request();
            guard(&self.credential_grant).take();
            self.connections.pause();
            self.security_keys.clear_choices();
            if let Some(opened) = store.as_mut() {
                opened.lock();
            }
            guard(&self.found).clear();
            guard(&self.last).take();
            self.clipboard.wipe();
            let settings = self.settings();
            if settings.while_locked == WhileLocked::CloseAll {
                for id in &settings.enabled {
                    self.connections.suspend(id);
                }
            }
        }
        self.connections.wait_for_sign_ins();
    }

    /// Opens another store file (#20) and remembers it. Every host of the current store is
    /// turned off first, since the ids belong to that store.
    pub fn open(&self, path: &Path) -> Result<(), Failure> {
        let mut store = self.store();
        let reopened = match store.as_mut() {
            Some(opened) => opened.reopen(path)?,
            None => false,
        };
        let replacement = if reopened {
            None
        } else {
            Some(Store::open(path, Seen::new(&self.seen), self.cost)?)
        };
        self.cancel_request();
        guard(&self.credential_grant).take();
        let enabled = std::mem::take(&mut self.settings_mut().enabled);
        for id in &enabled {
            self.connections.disable(id);
        }
        // The old store's lock is released before the new path is saved.
        if let Some(replacement) = replacement {
            *store = Some(replacement);
        }
        self.update(|settings| settings.store = Some(path.to_owned()))?;
        *guard(&self.problem) = None;
        guard(&self.failures).clear();
        guard(&self.last).take();
        guard(&self.found).clear();
        Ok(())
    }

    /// Selects the previous copy without replacing the damaged file until it is unlocked.
    pub fn open_previous_store(&self) -> Result<(), Failure> {
        let path = self.store_path()?;
        let mut store = self.store();
        if let Some(opened) = store.as_mut() {
            let preview = opened.prepare_previous()?;
            self.clear_enabled_hosts(true)?;
            opened.select_previous(preview);
        } else {
            let preview = Store::open_previous(&path, Seen::new(&self.seen), self.cost)?;
            self.clear_enabled_hosts(true)?;
            *store = Some(preview);
        }
        self.cancel_request();
        guard(&self.credential_grant).take();
        self.connections.pause();
        *guard(&self.problem) = None;
        guard(&self.failures).clear();
        guard(&self.last).take();
        Ok(())
    }

    /// Writes a copy of the store for another machine (#20).
    pub fn export(&self, to: &Path) -> Result<(), Failure> {
        let store = self.store();
        store.as_ref().ok_or(StoreError::Locked)?.export(to)?;
        Ok(())
    }

    pub fn change_password(&self, current: &str, new: &str) -> Result<(), Failure> {
        let mut store = self.store();
        store
            .as_mut()
            .ok_or(StoreError::Locked)?
            .change_password(current, new)?;
        Ok(())
    }

    /// Leaves only security keys to open the store.
    pub fn remove_password(&self, current: &str) -> Result<(), Failure> {
        Ok(self.unlocked()?.remove_password(current)?)
    }

    /// Gives a store without a password one again.
    pub fn set_password(&self, new: &str) -> Result<(), Failure> {
        let mut store = self.unlocked()?;
        self.require_store_change(&store, CredentialChange::AddPassword, true)?;
        Ok(store.set_password(new)?)
    }

    /// Makes a recovery key and returns it, the one time it is shown. Checks the password of a
    /// store that has one.
    pub fn new_recovery_key(&self, password: Option<&str>) -> Result<Zeroizing<String>, Failure> {
        let mut store = self.unlocked()?;
        self.require_store_change(&store, CredentialChange::MakeRecoveryKey, true)?;
        Ok(store.new_recovery_key(password)?)
    }

    pub fn remove_recovery_key(&self) -> Result<(), Failure> {
        Ok(self.unlocked()?.remove_recovery_key()?)
    }

    /// Unlocks with the recovery key and sets a new password, like [`App::unlock`].
    pub fn recover(&self, key: &str, new: &str, anyway: bool) -> Result<(), Failure> {
        let mut store = self.store();
        let opened = store.as_mut().ok_or(StoreError::Locked)?;
        self.refresh_for_unlock(opened)?;
        opened.recover_loaded(key, new, anyway)?;
        self.connections.resume(&self.settings().control_path);
        Ok(())
    }

    pub fn add_host(&self, form: HostForm) -> Result<String, Failure> {
        let input = form.input();
        Ok(self.unlocked()?.add_host(&input)?)
    }

    /// Saves the edit and re-arms this host when its sign-in details change.
    pub fn edit_host(&self, id: &str, form: HostForm) -> Result<(), Failure> {
        self.edit_host_with_password(id, form, None)
    }

    pub(crate) fn edit_host_with_password(
        &self,
        id: &str,
        form: HostForm,
        store_password: Option<&str>,
    ) -> Result<(), Failure> {
        let mut store = self.unlocked()?;
        let proof = self.host_key_proof(&store, Some(id), &form, store_password)?;
        let edit = store.edit_host_confirmed(id, &form.input(), proof)?;
        match edit {
            HostEdit::Reconnect => self.connections.replace_host(id),
            HostEdit::Retry => self.connections.check_host(id),
            HostEdit::Unchanged => {}
        }
        Ok(())
    }

    /// Turns the host off and removes it from the store.
    pub fn remove_host(&self, id: &str) -> Result<(), Failure> {
        self.disable(id)?;
        self.unlocked()?.remove_host(id)?;
        Ok(())
    }

    /// Signs the host in and keeps its control socket (#17). Blocks until it is up or failed; a
    /// failure leaves it off and is shown on its row.
    pub fn enable(&self, id: &str) -> Result<(), Failure> {
        guard(&self.failures).remove(id);
        self.update(|settings| {
            if !settings.enabled.iter().any(|enabled| enabled == id) {
                settings.enabled.push(id.to_owned());
            }
        })?;
        let control = self.settings().control_path;
        self.connect(id, &control)
    }

    /// Closes the host's control socket and forgets that it was on.
    pub fn disable(&self, id: &str) -> Result<(), Failure> {
        self.connections.disable(id);
        guard(&self.failures).remove(id);
        let mut last = guard(&self.last);
        if last.as_ref().is_some_and(|(host, _)| host == id) {
            *last = None;
        }
        drop(last);
        self.update(|settings| settings.enabled.retain(|enabled| enabled != id))?;
        Ok(())
    }

    /// Retry only the connection selected in the host list.
    pub fn retry(&self, id: &str) {
        self.connections.check_host(id);
    }

    /// Test Connection: signs in once with the form as it is, saved or not, then closes.
    pub fn test(&self, id: Option<&str>, form: HostForm) -> Result<(), Failure> {
        self.test_with_password(id, form, None)
    }

    pub(crate) fn test_with_password(
        &self,
        id: Option<&str>,
        form: HostForm,
        store_password: Option<&str>,
    ) -> Result<(), Failure> {
        self.connections.test_from(|| {
            let store = self.unlocked()?;
            let proof = self.host_key_proof(&store, id, &form, store_password)?;
            let host = store.draft_host(id, &form.input(), proof)?;
            Ok(Login::new(&host, &store.body()?.keys)?)
        })
    }

    /// The host keys the server offers, for the form to accept.
    pub fn scan(&self, address: &str, port: u16) -> Result<Vec<ScanView>, Failure> {
        Ok(scan(address, port)?
            .into_iter()
            .map(ScanView::from)
            .collect())
    }

    /// Adds a key and returns it, so a generated key's public key can be copied at once.
    pub fn add_key(&self, form: KeyForm, store_password: Option<&str>) -> Result<KeyView, Failure> {
        self.add_input(&form.input(), store_password)
    }

    fn add_input(
        &self,
        input: &KeyInput,
        store_password: Option<&str>,
    ) -> Result<KeyView, Failure> {
        let mut store = self.unlocked()?;
        if matches!(input, KeyInput::Pkcs11 { .. }) {
            store.confirm(store_password)?;
            self.require_store_change(&store, CredentialChange::RegisterProvider, true)?;
        }
        let id = store.add_key(input)?;
        let key = store
            .keys()?
            .into_iter()
            .find(|key| key.id == id)
            .ok_or(StoreError::NotFound)?;
        Ok(KeyView::from(key))
    }

    /// Imports the private key file at `path`, checked with `passphrase` when it is encrypted.
    pub fn import_key(
        &self,
        name: String,
        path: &Path,
        passphrase: Option<Zeroizing<String>>,
    ) -> Result<KeyView, Failure> {
        let size = std::fs::metadata(path)?.len();
        if size > KEY_FILE_LIMIT {
            return Err(Failure::message("That file is too large to be an SSH key."));
        }
        let private = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|_| Failure::message("That file is not an OpenSSH private key."))?,
        );
        self.add_input(
            &KeyInput::Import {
                name,
                private,
                passphrase,
            },
            None,
        )
    }

    pub fn remove_key(&self, id: &str) -> Result<(), Failure> {
        Ok(self.unlocked()?.remove_key(id)?)
    }

    pub fn settings_form(&self) -> SettingsForm {
        SettingsForm::new(&self.settings(), guard(&self.shortcut_note).clone())
    }

    /// Saves the window's settings. A new control path applies to the next sign-in; the idle
    /// timeout applies at the next poll, the clipboard time to the next copy, and new shortcuts
    /// at once.
    pub fn save_settings(&self, form: SettingsForm) -> Result<(), Failure> {
        let control = ControlPath::new(form.control_path).map_err(ConnectError::from)?;
        if self.settings().control_path != control {
            let hosts = {
                let store = self.store();
                match store.as_ref().filter(|store| !store.is_locked()) {
                    Some(store) => store.hosts()?,
                    None => Vec::new(),
                }
            };
            control
                .check_targets(hosts.into_iter().map(|host| {
                    (
                        host.name,
                        SocketTarget {
                            host: host.address,
                            port: host.port,
                            user: host.user,
                        },
                    )
                }))
                .map_err(ConnectError::from)?;
        }
        if !Settings::CLIPBOARD_RANGE.contains(&form.clipboard_seconds) {
            return Err(Failure::message(
                "Quick secrets stay on the clipboard for 5 to 600 seconds.",
            ));
        }
        let shortcuts = Shortcuts {
            pick: form.shortcuts.pick.trim().to_owned(),
            repeat: form.shortcuts.repeat.trim().to_owned(),
        };
        if shortcuts.pick.is_empty() || shortcuts.repeat.is_empty() {
            return Err(Failure::message("Both quick secret shortcuts need keys."));
        }
        if shortcuts.pick.eq_ignore_ascii_case(&shortcuts.repeat) {
            return Err(Failure::message(
                "The pick and repeat shortcuts need different keys.",
            ));
        }
        let changed = self.settings().shortcuts != shortcuts;
        self.update(|settings| {
            settings.control_path = control;
            settings.while_locked = form.while_locked;
            settings.idle_lock_minutes = form.idle_lock_minutes;
            settings.shortcuts = shortcuts;
            settings.clipboard_seconds = form.clipboard_seconds;
        })?;
        if changed {
            self.rebind();
        }
        Ok(())
    }

    /// Takes the shortcut setup of the shell and sets up the saved shortcuts with it.
    pub fn keys(&self, bind: Bind) {
        if self.bind.set(bind).is_ok() {
            self.rebind();
        }
    }

    fn rebind(&self) {
        if let Some(bind) = self.bind.get() {
            let problem = bind(&self.settings().shortcuts).err();
            if let Some(problem) = &problem {
                tracing::info!(problem = %problem, "native.shortcuts.unavailable");
            }
            *guard(&self.shortcut_note) = problem;
        }
    }

    /// The picker's list: the quick secret names of every connected host, in store order.
    pub fn picker(&self) -> PickerView {
        let hosts = {
            let store = self.store();
            let Some(body) = store.as_ref().and_then(|opened| opened.body().ok()) else {
                return PickerView {
                    locked: true,
                    hosts: Vec::new(),
                };
            };
            body.hosts()
        };
        let hosts = hosts
            .into_iter()
            .filter(|host| self.connections.state(&host.id) == Some(State::Connected))
            .map(|host| PickerHost {
                id: host.id,
                name: host.name,
                secrets: host
                    .secrets
                    .into_iter()
                    .map(|(id, name)| SecretView { id, name })
                    .collect(),
            })
            .collect();
        PickerView {
            locked: false,
            hosts,
        }
    }

    /// Copies quick secret `secret` of the connected host `host` and remembers it for repeat.
    pub fn copy(&self, host: &str, secret: &str) -> Result<(), Failure> {
        if self.connections.state(host) != Some(State::Connected) {
            return Err(Failure::message("That host is not connected."));
        }
        let store = self.store();
        let body = store.as_ref().ok_or(StoreError::Locked)?.body()?;
        let stored = body
            .host(host)?
            .secrets
            .iter()
            .find(|stored| stored.id == secret)
            .ok_or(StoreError::NotFound)?;
        self.clipboard
            .copy(&stored.value, self.settings().clipboard())
            .map_err(|error| {
                Failure::message(format!("The clipboard could not be used: {error}"))
            })?;
        *guard(&self.last) = Some((host.to_owned(), secret.to_owned()));
        Ok(())
    }

    /// The repeat shortcut: copies the last picked secret again while its host is connected.
    pub fn repeat(&self) -> Repeat {
        let unlocked = self
            .store()
            .as_ref()
            .is_some_and(|opened| !opened.is_locked());
        if !unlocked {
            return Repeat::Locked;
        }
        let Some((host, secret)) = guard(&self.last).clone() else {
            return Repeat::Nothing;
        };
        match self.copy(&host, &secret) {
            Ok(()) => Repeat::Copied,
            Err(_) => Repeat::Nothing,
        }
    }

    /// The idle timeout now, for the lock triggers.
    pub fn idle_lock(&self) -> Option<std::time::Duration> {
        self.settings().idle_lock()
    }

    /// Closes every connection, removes every socket and clears a quick secret still on the
    /// clipboard, as quitting does.
    pub fn close(&self) {
        self.connections.close();
        self.clipboard.wipe();
    }

    /// The enabled hosts that are not running, to turn back on after an unlock with
    /// [`App::reconnect`] (each may take a while).
    pub fn waiting(&self) -> Vec<String> {
        self.settings()
            .enabled
            .into_iter()
            .filter(|id| self.connections.state(id).is_none())
            .collect()
    }

    /// Turns an enabled host back on after an unlock; a failure turns it off.
    pub fn reconnect(&self, id: &str) {
        let control = self.settings().control_path;
        let _ = self.connect(id, &control);
    }

    /// Enables `id`; a failure turns it off and is kept for its row. When the store locked before
    /// its secrets were read, the host stays enabled and comes back after the next unlock.
    fn connect(&self, id: &str, control: &ControlPath) -> Result<(), Failure> {
        match self.connections.enable(id, control) {
            Ok(()) => Ok(()),
            Err(ConnectError::Cancelled) => Ok(()),
            Err(ConnectError::Locked) => Err(ConnectError::Locked.into()),
            Err(error) => {
                let message = error.to_string();
                guard(&self.failures).insert(id.to_owned(), message.clone());
                self.update(|settings| settings.enabled.retain(|enabled| enabled != id))?;
                Err(Failure::message(message))
            }
        }
    }

    fn refresh_for_unlock(&self, opened: &mut Store) -> Result<(), Failure> {
        if opened.refresh_for_unlock()? {
            self.cancel_request();
            self.clear_enabled_hosts(false)?;
        }
        Ok(())
    }

    fn clear_enabled_hosts(&self, require_save: bool) -> Result<(), Failure> {
        let mut settings = self.settings_mut();
        if settings.enabled.is_empty() {
            return Ok(());
        }
        let mut updated = settings.clone();
        let enabled = std::mem::take(&mut updated.enabled);
        let saved = updated.save(&self.settings_path);
        if saved.is_ok() || !require_save {
            *settings = updated;
            drop(settings);
            for id in enabled {
                self.connections.disable(&id);
            }
        }
        Ok(saved?)
    }

    fn store(&self) -> MutexGuard<'_, Option<Store>> {
        guard(&self.store)
    }

    /// The store while unlocked, held for one change.
    fn unlocked(&self) -> Result<Unlocked<'_>, Failure> {
        let store = self.store();
        match store.as_ref() {
            Some(opened) if !opened.is_locked() => Ok(Unlocked(store)),
            _ => Err(StoreError::Locked.into()),
        }
    }

    fn store_path(&self) -> Result<PathBuf, Failure> {
        self.settings()
            .store_path()
            .ok_or_else(|| Failure::message("HOME is not set, so the store has no place."))
    }

    fn settings(&self) -> Settings {
        guard(&self.settings).clone()
    }

    fn settings_mut(&self) -> MutexGuard<'_, Settings> {
        guard(&self.settings)
    }

    /// Changes the settings and saves them.
    fn update(&self, change: impl FnOnce(&mut Settings)) -> Result<(), Failure> {
        let mut settings = self.settings_mut();
        change(&mut settings);
        settings.save(&self.settings_path)?;
        Ok(())
    }
}

/// The unlocked store behind its lock.
struct Unlocked<'a>(MutexGuard<'a, Option<Store>>);

impl std::ops::Deref for Unlocked<'_> {
    type Target = Store;

    fn deref(&self) -> &Store {
        self.0.as_ref().expect("checked unlocked when taken")
    }
}

impl std::ops::DerefMut for Unlocked<'_> {
    fn deref_mut(&mut self) -> &mut Store {
        self.0.as_mut().expect("checked unlocked when taken")
    }
}

/// Host `id`'s sign-in from the unlocked store, for the connections.
fn login(store: &Mutex<Option<Store>>, id: &str) -> Result<Login, ConnectError> {
    let store = guard(store);
    let body = store
        .as_ref()
        .and_then(|opened| opened.body().ok())
        .ok_or(ConnectError::Locked)?;
    let host = body.host(id).map_err(|_| ConnectError::Cancelled)?;
    Login::new(host, &body.keys)
}

/// Why a security key request failed: the key's own reason when it has one, else the vault's.
fn failed(key: StoreKey<'_>, error: StoreError) -> Failure {
    match key.error() {
        Some(reason) => {
            tracing::info!(reason = reason.code(), "native.fido.request.failed");
            reason.into()
        }
        None if matches!(error, StoreError::WrongPassword) => {
            Failure::message("This security key does not unlock the store.")
        }
        None => error.into(),
    }
}

/// Takes a lock; a panic elsewhere leaves the data as it was, which is still usable.
fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
