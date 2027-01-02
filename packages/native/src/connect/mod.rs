//! Enabled hosts (#17, ADR-001): the system `ssh` signs in once as a control master and keeps the
//! socket open, so a terminal `ssh` to the same host needs no prompt. SSHable answers the master's
//! prompts through the broker and its key through a private agent, then wipes both once the master
//! is up: an authenticated master needs no secret, and a reconnect reads them again.
//!
//! A watcher thread reconnects masters that drop (#18): it sees the master exit (its keep-alives
//! give up after about 45 seconds), checks live masters after a sleep or a network change, and
//! signs in again with backoff at the same socket path.
//!
//! Disabling a host, quitting and dropping [`Connections`] close the master and remove its socket.

mod agent;
mod ask;
mod attempts;
mod broker;
mod helper;
#[cfg(target_os = "linux")]
mod owned;
mod peer;
mod watch;

pub use crate::connect::ask::Ask;
pub use crate::connect::helper::helper;

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ssh_key::{Algorithm, PrivateKey};
use zeroize::Zeroizing;

use crate::connect::agent::{Agent, Signing};
use crate::connect::ask::{Asks, Device};
use crate::connect::attempts::{Attempt, Attempts};
use crate::connect::broker::{Broker, Notes, Session};
use crate::connect::helper::{BROKER, KNOWN};
#[cfg(target_os = "linux")]
use crate::connect::owned::{OwnedMaster, Ownership};
use crate::connect::peer::Peer;
use crate::connect::watch::Watch;
use crate::control::{
    ControlError, ControlPath, Target, local_command, open_control_socket, secure, socket_identity,
};
use crate::fido::{FidoError, SecurityKeys};
use crate::folders;
use crate::store::{Host, Key, KeyKind, Totp, item_id};

/// How long a sign-in may take: the TCP connect (`ConnectTimeout`), the prompts and slow PAM.
const SIGN_IN: Duration = Duration::from_secs(45);
/// The same with a security key (#35), whose PIN and touch take the person a while. `sshd` gives up
/// after two minutes (`LoginGraceTime`).
const SIGN_IN_BY_HAND: Duration = Duration::from_secs(110);
/// How long a master gets to exit after `ssh -O exit` before it is killed.
const EXIT: Duration = Duration::from_secs(3);
const LOCK_WAIT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(100);
/// How often the watcher looks at the masters, the clock and the network.
const TICK: Duration = Duration::from_secs(1);
/// How long a master may take to run `true` on the host after a sleep or a network change before
/// SSHable counts the connection as dead.
const PROBE: Duration = Duration::from_secs(10);
/// Failed reconnects before the row shows Failed and retries slow down to [`SLOW`].
const FAILED: u32 = 5;
const SLOW: Duration = Duration::from_secs(300);

/// What one sign-in needs, read from the unlocked store and wiped when dropped.
pub struct Login {
    /// The host's id and name, to say which one asks for a touch.
    host: (String, String),
    target: Target,
    password: Option<Zeroizing<String>>,
    totp: Option<Zeroizing<Totp>>,
    identity: Identity,
    /// A security key the server asks for on top of the rest.
    security_key: Option<Box<PrivateKey>>,
    host_keys: Vec<String>,
}

enum Identity {
    None,
    /// A decrypted private key, served by the agent.
    Agent(Box<PrivateKey>),
    /// A FIDO2 key: its handle, signed for on the connected device (#35).
    SecurityKey(Box<PrivateKey>),
    /// `ssh` signs through the token; the PIN answers `Enter PIN for`.
    Pkcs11 {
        provider: String,
        pin: Option<Zeroizing<String>>,
    },
}

/// Reads host `id`'s sign-in from the store each time it connects, so a reconnect uses the
/// current secrets. Returns [`ConnectError::Locked`] while the store is locked.
type Logins = dyn Fn(&str) -> Result<Login, ConnectError> + Send + Sync;

/// The masters of enabled hosts, the broker that answers their prompts, and the watcher that
/// reconnects them (#18).
pub struct Connections {
    shared: Arc<Shared>,
    watcher: Mutex<Option<JoinHandle<()>>>,
}

struct Shared {
    runtime: PathBuf,
    /// The SSHable binary, run by `ssh` in helper mode.
    helper: PathBuf,
    broker: Broker,
    #[cfg(target_os = "linux")]
    ownership: Ownership,
    logins: Box<Logins>,
    security_keys: Arc<SecurityKeys>,
    asks: Arc<Asks>,
    attempts: Attempts,
    /// Enabled hosts by id. The watcher waits on `signal` with this lock.
    hosts: Mutex<HashMap<String, Entry>>,
    socket_claims: Arc<Mutex<HashMap<PathBuf, String>>>,
    signal: Condvar,
    /// Set by [`Connections::check`] until the watcher acts on it.
    checked: AtomicBool,
    closed: AtomicBool,
    /// Reconnects and checks in flight, at most one per host.
    workers: Mutex<Vec<JoinHandle<()>>>,
}

/// What an enabled host's row shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The first sign-in is running.
    Connecting,
    Connected,
    /// The connection dropped and SSHable signs in again. `reason` is the last failure, if any.
    Reconnecting {
        reason: Option<String>,
    },
    /// The connection dropped while the store was locked. It reconnects after the unlock.
    Locked,
    /// Repeated failures. `retrying` says whether SSHable keeps trying at a slow pace; it stops
    /// after a refused sign-in, so a wrong password never locks the account.
    Failed {
        reason: String,
        retrying: bool,
    },
}

struct Entry {
    control: ControlPath,
    /// Set when the host is disabled or the app quits; a sign-in in flight stops at once. Each
    /// enable gets a new one, which also tells a late worker that the host it served is gone.
    cancel: Arc<AtomicBool>,
    phase: Phase,
    /// Failed sign-ins since the last connection.
    failures: u32,
    sent_secret_on_failure: bool,
    check_requested: bool,
    reason: Option<String>,
    /// When the last sign-in succeeded, so a reconnect never offers the same TOTP code twice.
    signed_in: Option<SystemTime>,
}

enum Phase {
    /// The first sign-in, run by [`Connections::enable`].
    Starting,
    Up(Master),
    /// A worker checks that the master still reaches the host; it holds the master meanwhile.
    Probing,
    /// A worker signs in again.
    Busy,
    /// A host edit is closing the master for the old target.
    Retiring,
    /// The next attempt is due at this time.
    Waiting(Instant),
    /// The store is locked; waits for [`Connections::check`].
    Locked,
    /// The server refused the sign-in; waits for [`Connections::check_host`].
    Stopped,
}

/// What a worker does for one host.
enum Job {
    /// Check that a master that looks alive still reaches the host.
    Probe(Master),
    /// Sign in again, after stopping what is left of the old master.
    Reconnect(Option<Master>),
}

struct Master {
    child: Child,
    _claim: Box<SocketClaim>,
    #[cfg(target_os = "linux")]
    _owned: OwnedMaster,
    control: ControlPath,
    target: Target,
    path: PathBuf,
}

/// Reserves a resolved path through authentication and the lifetime of its master.
struct SocketClaim {
    paths: Arc<Mutex<HashMap<PathBuf, String>>>,
    path: PathBuf,
}

impl Drop for SocketClaim {
    fn drop(&mut self) {
        self.paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.path);
    }
}

/// One worker's host and job.
struct Task {
    id: String,
    cancel: Arc<AtomicBool>,
    control: ControlPath,
    signed_in: Option<SystemTime>,
    job: Job,
}

/// Schedules a replacement after this generation has finished using its socket.
struct Generation<'a> {
    shared: &'a Shared,
    id: &'a str,
    cancel: &'a Arc<AtomicBool>,
}

impl Drop for Generation<'_> {
    fn drop(&mut self) {
        self.shared.finish_retiring(self.id, self.cancel);
    }
}

/// Why a host could not be enabled or tested. The text is for the person; it never holds a
/// secret.
#[derive(Debug)]
pub enum ConnectError {
    /// No host key is pinned, so nothing could be checked.
    NoHostKey,
    /// The server's host key is not pinned. `offered` is the fingerprint of the offered key.
    /// SSHable never accepts a new key on its own.
    HostKeyChanged {
        offered: Option<String>,
    },
    /// The server asked for the password a second time.
    WrongPassword,
    /// The server asked for a TOTP code a second time.
    WrongCode,
    /// The server refused the credentials.
    /// The sign-in ended after askpass had returned a secret.
    EndedAfterSecret,
    /// The server asked something SSHable does not answer, or a secret the host does not have.
    Prompt {
        sent_secret: bool,
    },
    /// The host could not be reached; the text is `ssh`'s.
    SignInFailed,
    /// A master that SSHable did not start already answers on the socket.
    AlreadyOpen(PathBuf),
    /// The store is locked, so the secrets cannot be read.
    Locked,
    /// The host was disabled while it signed in.
    Cancelled,
    /// The sign-in did not finish in time.
    Timeout,
    /// The host's security key did not sign.
    SecurityKey(FidoError),
    /// The stored key does not open; the store is damaged.
    Key,
    /// A local SSH setup error.
    Ssh(String),
    Control(ControlError),
    Io(io::Error),
}

impl Login {
    /// The sign-in of `host` with its key from `keys`. The key is decrypted here, in memory.
    pub fn new(host: &Host, keys: &[Key]) -> Result<Self, ConnectError> {
        let find = |id: &Option<String>| {
            id.as_ref()
                .map(|id| {
                    keys.iter()
                        .find(|key| &key.id == id)
                        .ok_or(ConnectError::Key)
                })
                .transpose()
        };
        let security_key = match find(&host.security_key)?.map(|key| &key.kind) {
            None => None,
            Some(KeyKind::Openssh {
                private,
                passphrase,
            }) => Some(open_key(private, passphrase.as_deref())?),
            Some(KeyKind::Pkcs11 { .. }) => return Err(ConnectError::Key),
        };
        let identity = match find(&host.key)?.map(|key| &key.kind) {
            None => Identity::None,
            Some(KeyKind::Openssh {
                private,
                passphrase,
            }) => {
                let key = open_key(private, passphrase.as_deref())?;
                if matches!(
                    key.algorithm(),
                    Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
                ) {
                    Identity::SecurityKey(key)
                } else {
                    Identity::Agent(key)
                }
            }
            Some(KeyKind::Pkcs11 { provider, pin, .. }) => Identity::Pkcs11 {
                provider: provider.clone(),
                pin: pin.clone().map(Zeroizing::new),
            },
        };
        Ok(Self {
            host: (host.id.clone(), host.name.clone()),
            target: Target {
                host: host.address.clone(),
                port: host.port,
                user: host.user.clone(),
            },
            password: host.password.clone().map(Zeroizing::new),
            totp: host.totp.clone().map(Zeroizing::new),
            identity,
            security_key,
            host_keys: host.host_keys.clone(),
        })
    }

    pub fn target(&self) -> &Target {
        &self.target
    }
}

/// Parses a stored OpenSSH key and decrypts it in memory.
fn open_key(private: &str, passphrase: Option<&str>) -> Result<Box<PrivateKey>, ConnectError> {
    let key = PrivateKey::from_openssh(private).map_err(|_| ConnectError::Key)?;
    if !key.is_encrypted() {
        return Ok(Box::new(key));
    }
    let passphrase = passphrase.ok_or(ConnectError::Key)?;
    key.decrypt(passphrase.as_bytes())
        .map(Box::new)
        .map_err(|_| ConnectError::Key)
}

impl fmt::Debug for Login {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Login").finish_non_exhaustive()
    }
}

impl Connections {
    /// Where the broker and agent sockets live (`folders`).
    pub fn runtime() -> Option<PathBuf> {
        folders::runtime()
    }

    /// Readies `runtime` (created `0700`, refused when others can write to it), starts the broker
    /// and the watcher. `helper` is the SSHable binary; `logins` reads a host's sign-in,
    /// and hosts with a FIDO2 key sign on `security_keys`.
    pub fn new(
        runtime: &Path,
        helper: PathBuf,
        security_keys: Arc<SecurityKeys>,
        logins: impl Fn(&str) -> Result<Login, ConnectError> + Send + Sync + 'static,
    ) -> Result<Self, ConnectError> {
        // Both paths become `ssh -o` values, which split on spaces and quotes.
        for path in [runtime, helper.as_path()] {
            if path
                .to_string_lossy()
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\''))
            {
                return Err(ConnectError::Ssh(format!(
                    "{} contains spaces or quotes, which ssh options cannot carry.",
                    path.display()
                )));
            }
        }
        secure(runtime)?;
        #[cfg(target_os = "linux")]
        let ownership = Ownership::open(runtime)?;
        let shared = Arc::new(Shared {
            runtime: runtime.to_owned(),
            helper,
            broker: Broker::start(runtime)?,
            #[cfg(target_os = "linux")]
            ownership,
            logins: Box::new(logins),
            security_keys,
            asks: Arc::default(),
            attempts: Attempts::default(),
            hosts: Mutex::new(HashMap::new()),
            socket_claims: Arc::default(),
            signal: Condvar::new(),
            checked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            workers: Mutex::new(Vec::new()),
        });
        let watching = Arc::clone(&shared);
        let watcher = std::thread::Builder::new()
            .name("sshable-watch".to_owned())
            .spawn(move || watching.watch())?;
        Ok(Self {
            shared,
            watcher: Mutex::new(Some(watcher)),
        })
    }

    /// Signs host `id` in and keeps its master on the socket `control` gives, reconnecting it
    /// when it drops. Blocks until the master is up or the first sign-in failed, which leaves the
    /// host off. An enabled host stays as it is.
    pub fn enable(&self, id: &str, control: &ControlPath) -> Result<(), ConnectError> {
        let cancel = Arc::new(AtomicBool::new(false));
        let _attempt = {
            let mut hosts = self.shared.hosts();
            if hosts.contains_key(id) {
                return Ok(());
            }
            let attempt = self.shared.attempts.begin(&cancel)?;
            hosts.insert(
                id.to_owned(),
                Entry {
                    control: control.clone(),
                    cancel: Arc::clone(&cancel),
                    phase: Phase::Starting,
                    failures: 0,
                    sent_secret_on_failure: false,
                    check_requested: false,
                    reason: None,
                    signed_in: None,
                },
            );
            attempt
        };
        let _generation = Generation {
            shared: &self.shared,
            id,
            cancel: &cancel,
        };
        let result =
            (self.shared.logins)(id).and_then(|login| self.shared.sign_in(login, control, &cancel));
        let mut hosts = self.shared.hosts();
        let entry = hosts.get_mut(id).filter(|entry| entry.active(&cancel));
        match (result, entry) {
            (Ok(master), Some(entry)) => {
                entry.phase = Phase::Up(master);
                entry.signed_in = Some(SystemTime::now());
                tracing::info!(host_id = %id, "native.connection.enabled");
                Ok(())
            }
            (Ok(master), None) => {
                drop(hosts);
                stop(master);
                Err(ConnectError::Cancelled)
            }
            (Err(error), Some(_)) => {
                hosts.remove(id);
                tracing::warn!(host_id = %id, reason = error.code(), "native.connection.failed");
                Err(error)
            }
            (Err(_), None) => Err(ConnectError::Cancelled),
        }
    }

    /// Closes host `id`'s master and removes its socket. A sign-in or reconnect in flight stops.
    pub fn disable(&self, id: &str) {
        let entry = self.shared.hosts().remove(id);
        if let Some(entry) = entry {
            entry.cancel.store(true, Ordering::Release);
            if let Phase::Up(master) = entry.phase {
                stop(master);
            }
            tracing::info!(host_id = %id, "native.connection.disabled");
        }
    }

    /// What host `id`'s row shows, or `None` when it is not enabled.
    pub fn state(&self, id: &str) -> Option<State> {
        self.shared.hosts().get(id).map(Entry::state)
    }

    /// The sign-in that waits for a touch or a PIN, if any (#35).
    pub fn ask(&self) -> Option<Ask> {
        self.shared.asks.current()
    }

    /// Gives the security key's PIN to the sign-in that asks for it. It is not kept.
    pub fn answer(&self, pin: Zeroizing<String>) {
        self.shared.asks.answer(pin);
    }

    pub(crate) fn choose_key(&self, id: String) {
        self.shared.asks.choose(id);
    }

    /// Stops the sign-in that waits for the security key.
    pub fn refuse(&self) {
        self.shared.asks.cancel();
    }

    /// Probes live hosts and wakes pending hosts after unlock. Refused hosts stay stopped.
    pub fn check(&self) {
        self.shared.checked.store(true, Ordering::Release);
        self.shared.signal.notify_all();
    }

    /// Restores paused hosts using the control path currently in Settings.
    pub fn resume(&self, control: &ControlPath) {
        for entry in self.shared.hosts().values_mut() {
            if matches!(entry.phase, Phase::Locked) {
                entry.control = control.clone();
            }
        }
        self.shared.attempts.resume();
        self.check();
    }

    /// Disallow sign-ins and cancel the ones that already started.
    pub fn pause(&self) {
        let mut hosts = self.shared.hosts();
        self.shared.attempts.pause();
        for entry in hosts.values_mut() {
            if matches!(entry.phase, Phase::Starting | Phase::Busy) {
                drop(entry.suspend());
            }
        }
    }

    /// Includes the store's security key request in the cancellation wait.
    pub(crate) fn track_key_request(
        &self,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Attempt<'_>, ConnectError> {
        self.shared.attempts.key_request(cancel)
    }

    /// Wait for cancelled operations to release their secrets. Hardware or an OS call can
    /// outlast the sleep inhibitor deadline.
    pub fn wait_for_sign_ins(&self) {
        if !self.shared.attempts.wait_for_cancelled(LOCK_WAIT) {
            tracing::warn!("native.connection.cancel-timeout");
        }
    }

    /// An explicit retry or a sign-in edit may rearm only the named host.
    pub fn check_host(&self, id: &str) {
        if let Some(entry) = self.shared.hosts().get_mut(id) {
            entry.check_requested = true;
        }
        self.shared.signal.notify_all();
    }

    /// Closes the previous target and signs in again with the saved details.
    pub fn replace_host(&self, id: &str) {
        let (cancel, old) = {
            let mut hosts = self.shared.hosts();
            let Some(entry) = hosts.get_mut(id) else {
                return;
            };
            if matches!(entry.phase, Phase::Retiring) {
                return;
            }
            entry.cancel.store(true, Ordering::Release);
            entry.check_requested = false;
            entry.signed_in = None;
            (
                Arc::clone(&entry.cancel),
                std::mem::replace(&mut entry.phase, Phase::Retiring),
            )
        };
        match old {
            Phase::Starting | Phase::Busy | Phase::Probing => {}
            Phase::Up(master) => {
                stop(master);
                self.shared.finish_retiring(id, &cancel);
            }
            _ => self.shared.finish_retiring(id, &cancel),
        }
    }

    /// Closes this connection on lock, preserving its retry history for the next unlock.
    pub fn suspend(&self, id: &str) {
        let master = {
            let mut hosts = self.shared.hosts();
            let Some(entry) = hosts.get_mut(id) else {
                return;
            };
            entry.suspend()
        };
        if let Some(master) = master {
            stop(master);
        }
    }

    /// Test Connection: signs in once with `login` on a socket of its own, then closes it.
    pub fn test(&self, login: Login) -> Result<(), ConnectError> {
        self.test_from(|| Ok(login))
    }

    /// Obtains the draft only after sign-in is admitted.
    pub(crate) fn test_from<E>(&self, login: impl FnOnce() -> Result<Login, E>) -> Result<(), E>
    where
        E: From<ConnectError>,
    {
        let cancel = Arc::new(AtomicBool::new(false));
        let _attempt = self.shared.attempts.begin(&cancel)?;
        let login = login()?;
        let pattern = format!("{}/test-%C", self.shared.runtime.display());
        let control = ControlPath::new(pattern).map_err(ConnectError::from)?;
        match self.shared.sign_in(login, &control, &cancel) {
            Ok(master) => {
                stop(master);
                tracing::info!("native.connection.tested");
                Ok(())
            }
            Err(error) => {
                tracing::info!(reason = error.code(), "native.connection.test-failed");
                Err(error.into())
            }
        }
    }

    /// Closes every master and removes every socket, as quitting does. Reconnects in flight stop.
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        self.shared.attempts.close();
        self.shared.signal.notify_all();
        let watcher = self
            .watcher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(watcher) = watcher {
            let _ = watcher.join();
        }
        let masters: Vec<Master> = self
            .shared
            .hosts()
            .drain()
            .filter_map(|(_, entry)| {
                entry.cancel.store(true, Ordering::Release);
                match entry.phase {
                    Phase::Up(master) => Some(master),
                    _ => None,
                }
            })
            .collect();
        for master in masters {
            stop(master);
        }
        let workers = std::mem::take(&mut *self.shared.workers());
        for worker in workers {
            let _ = worker.join();
        }
        self.wait_for_sign_ins();
        self.shared.broker.close();
    }
}

impl Drop for Connections {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    fn hosts(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.hosts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finish_retiring(&self, id: &str, cancel: &Arc<AtomicBool>) {
        if let Some(entry) = self.hosts().get_mut(id).filter(|entry| {
            Arc::ptr_eq(&entry.cancel, cancel) && matches!(entry.phase, Phase::Retiring)
        }) {
            entry.cancel = Arc::new(AtomicBool::new(false));
            entry.check_requested = true;
            entry.phase = Phase::Waiting(Instant::now());
            self.signal.notify_all();
        }
    }

    fn workers(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        self.workers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The watcher: notices masters that exit, checks live ones after a sleep or a network change,
    /// and starts each reconnect when it is due.
    fn watch(self: Arc<Self>) {
        let mut watch = Watch::new();
        let mut hosts = self.hosts();
        loop {
            hosts = match self.signal.wait_timeout(hosts, TICK) {
                Ok((hosts, _)) => hosts,
                Err(poisoned) => poisoned.into_inner().0,
            };
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            #[cfg(target_os = "linux")]
            {
                drop(hosts);
                self.ownership.reap_pending();
                hosts = self.hosts();
            }
            let checked = self.checked.swap(false, Ordering::AcqRel);
            let moved = watch.moved();
            let now = Instant::now();
            let mut jobs = Vec::new();
            for (id, entry) in hosts.iter_mut() {
                let exited = match &mut entry.phase {
                    Phase::Up(master) => !running(&mut master.child),
                    _ => false,
                };
                let requested = entry.check_requested;
                let probe = match &entry.phase {
                    Phase::Up(_) if exited => {
                        tracing::warn!(host_id = %id, "native.connection.dropped");
                        false
                    }
                    Phase::Up(_) if moved || checked => true,
                    Phase::Waiting(due) if *due <= now || moved || checked || requested => false,
                    Phase::Locked if moved || checked || requested => false,
                    Phase::Stopped if requested => false,
                    _ => continue,
                };
                if requested {
                    entry.check_requested = false;
                    entry.failures = 0;
                    entry.sent_secret_on_failure = false;
                }
                let next = if probe { Phase::Probing } else { Phase::Busy };
                let job = match std::mem::replace(&mut entry.phase, next) {
                    Phase::Up(master) if probe => Job::Probe(master),
                    Phase::Up(master) => Job::Reconnect(Some(master)),
                    _ => Job::Reconnect(None),
                };
                jobs.push(Task {
                    id: id.clone(),
                    cancel: Arc::clone(&entry.cancel),
                    control: entry.control.clone(),
                    signed_in: entry.signed_in,
                    job,
                });
            }
            if jobs.is_empty() {
                continue;
            }
            let mut workers = self.workers();
            workers.retain(|worker| !worker.is_finished());
            for task in jobs {
                let shared = Arc::clone(&self);
                let spawned = std::thread::Builder::new()
                    .name("sshable-reconnect".to_owned())
                    .spawn(move || shared.work(task));
                match spawned {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        tracing::error!(error = %error, "native.connection.worker-failed")
                    }
                }
            }
        }
    }

    /// Runs one host's probe or reconnect and records the outcome, unless the host was disabled
    /// meanwhile.
    fn work(&self, task: Task) {
        let Task {
            id,
            cancel,
            control,
            signed_in,
            job,
        } = task;
        let _generation = Generation {
            shared: self,
            id: &id,
            cancel: &cancel,
        };
        let dead = match job {
            Job::Probe(master) => {
                if answers(&master, &cancel) {
                    let mut hosts = self.hosts();
                    match hosts.get_mut(&id).filter(|entry| entry.active(&cancel)) {
                        Some(entry) => entry.phase = Phase::Up(master),
                        None => {
                            drop(hosts);
                            stop(master);
                        }
                    }
                    return;
                }
                tracing::warn!(host_id = %id, "native.connection.unanswered");
                if let Some(entry) = self
                    .hosts()
                    .get_mut(&id)
                    .filter(|entry| entry.active(&cancel))
                {
                    entry.phase = Phase::Busy;
                }
                Some(master)
            }
            Job::Reconnect(master) => master,
        };
        // Stopping clears the old socket, so the new master listens at the same path.
        if let Some(master) = dead {
            stop(master);
        }
        if cancel.load(Ordering::Acquire) {
            return;
        }
        let mut attempt = None;
        let result = self.attempts.begin(&cancel).and_then(|active| {
            attempt = Some(active);
            self.login(&id, signed_in, &cancel)
                .and_then(|login| self.sign_in(login, &control, &cancel))
        });
        let mut hosts = self.hosts();
        let Some(entry) = hosts.get_mut(&id).filter(|entry| entry.active(&cancel)) else {
            drop(hosts);
            if let Ok(master) = result {
                stop(master);
            }
            return;
        };
        match result {
            Ok(master) => {
                entry.phase = Phase::Up(master);
                entry.failures = 0;
                entry.sent_secret_on_failure = false;
                entry.reason = None;
                entry.signed_in = Some(SystemTime::now());
                tracing::info!(host_id = %id, "native.connection.reconnected");
            }
            Err(error) => {
                tracing::warn!(
                    host_id = %id,
                    reason = error.code(),
                    failures = entry.failures + 1,
                    "native.connection.reconnect-failed"
                );
                entry.record_failure(&error);
            }
        }
    }

    /// Host `id`'s sign-in from the store. When its last sign-in used this TOTP period, waits for
    /// the next one: servers often refuse a code they have seen.
    fn login(
        &self,
        id: &str,
        signed_in: Option<SystemTime>,
        cancel: &AtomicBool,
    ) -> Result<Login, ConnectError> {
        let login = (self.logins)(id)?;
        if let (Some(totp), Some(signed_in)) = (&login.totp, signed_in) {
            let period = u64::from(totp.period.max(1));
            let step = |time: SystemTime| {
                time.duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs() / period)
            };
            while step(SystemTime::now()) == step(signed_in) {
                if cancel.load(Ordering::Acquire) {
                    return Err(ConnectError::Cancelled);
                }
                std::thread::sleep(POLL);
            }
        }
        Ok(login)
    }

    fn claim_socket(&self, path: &Path, name: &str) -> Result<SocketClaim, ControlError> {
        let path = socket_identity(path);
        let mut paths = self
            .socket_claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(first) = paths.get(&path) {
            return Err(ControlError::Collision {
                path,
                first: first.clone(),
                second: name.to_owned(),
            });
        }
        paths.insert(path.clone(), name.to_owned());
        Ok(SocketClaim {
            paths: Arc::clone(&self.socket_claims),
            path,
        })
    }

    fn sign_in(
        &self,
        login: Login,
        control: &ControlPath,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Master, ConnectError> {
        if cancel.load(Ordering::Acquire) {
            return Err(ConnectError::Cancelled);
        }
        if login.host_keys.is_empty() {
            return Err(ConnectError::NoHostKey);
        }
        let Login {
            host,
            target,
            password,
            totp,
            identity,
            security_key,
            host_keys,
        } = login;
        let path = control.prepare(&target)?;
        let claim = self.claim_socket(&path, &host.1)?;
        if path.exists() {
            return Err(ConnectError::AlreadyOpen(path));
        }
        let owner = Arc::new(AtomicU32::new(0));
        let refused: Arc<Mutex<Option<FidoError>>> = Arc::default();
        let refusal = || refused.lock().unwrap_or_else(PoisonError::into_inner);
        // The host's own key first, so a server that takes it alone never asks for a touch.
        let (key, device, pin, provider) = match identity {
            Identity::None => (None, None, None, None),
            Identity::Agent(key) => (Some(Signing::Held(key)), None, None, None),
            Identity::SecurityKey(key) => (None, Some(key), None, None),
            Identity::Pkcs11 { provider, pin } => (None, None, pin, Some(provider)),
        };
        let devices: Vec<_> = device.into_iter().chain(security_key).collect();
        let turn = if devices.is_empty() {
            None
        } else {
            Some(self.asks.turn(cancel)?)
        };
        let signing: Vec<Signing> = key
            .into_iter()
            .chain(devices.into_iter().map(|key| {
                Signing::Device(Device {
                    key,
                    keys: Arc::clone(&self.security_keys),
                    asks: Arc::clone(&self.asks),
                    host: host.clone(),
                    failure: Arc::clone(&refused),
                })
            }))
            .collect();
        let agent = if signing.is_empty() {
            None
        } else {
            let socket = self.runtime.join(format!("agent-{}.sock", item_id()));
            Some(Agent::start(socket, signing, Arc::clone(&owner))?)
        };
        let mut options = vec![
            "ControlMaster=yes".to_owned(),
            "ControlPersist=no".to_owned(),
            "UserKnownHostsFile=/dev/null".to_owned(),
            "GlobalKnownHostsFile=/dev/null".to_owned(),
            format!(
                "KnownHostsCommand={} {KNOWN} %I %t %K",
                escape(&self.helper)
            ),
            "StrictHostKeyChecking=yes".to_owned(),
            "UpdateHostKeys=no".to_owned(),
            "CheckHostIP=no".to_owned(),
            "PreferredAuthentications=publickey,keyboard-interactive,password".to_owned(),
            "NumberOfPasswordPrompts=1".to_owned(),
            "ConnectTimeout=10".to_owned(),
            "ServerAliveInterval=15".to_owned(),
            "ServerAliveCountMax=3".to_owned(),
            "ForwardAgent=no".to_owned(),
            "ClearAllForwardings=yes".to_owned(),
            "IdentityFile=none".to_owned(),
            "IdentitiesOnly=no".to_owned(),
            format!(
                "IdentityAgent={}",
                agent
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |agent| escape(agent.path()))
            ),
        ];
        if let Some(provider) = &provider {
            options.push(format!("PKCS11Provider={provider}"));
        }
        let mut arguments = vec!["-N", "-M"];
        for option in &options {
            arguments.extend(["-o", option.as_str()]);
        }
        let mut command = control.ssh(&target, &arguments);
        command
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("SSH_AUTH_SOCK")
            .env("SSH_ASKPASS", &self.helper)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(BROKER, self.broker.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Away from the terminal SSHable may run in, so a Ctrl-C there is SSHable's alone.
            .process_group(0);
        let session = Session {
            cancel: Arc::clone(cancel),
            password,
            totp,
            pin,
            host_keys,
            notes: Notes::default(),
        };
        if cancel.load(Ordering::Acquire) {
            return Err(ConnectError::Cancelled);
        }
        #[cfg(target_os = "linux")]
        let mut owned = self.ownership.prepare(&path, &mut command)?;
        let mut child = self.broker.spawn(&mut command, session)?;
        let pid = child.id();
        // The agent must recognize the child before the journal write can wait on disk.
        owner.store(pid, std::sync::atomic::Ordering::Release);
        #[cfg(target_os = "linux")]
        if let Err(error) = owned.process_started(pid) {
            tracing::warn!(kind = ?error.kind(), "native.connection.journal-update-failed");
        }
        let limit = if turn.is_some() {
            SIGN_IN_BY_HAND
        } else {
            SIGN_IN
        };
        // Once the security key failed there is nothing to wait for, whatever else `ssh` tries.
        let stop = || cancel.load(Ordering::Acquire) || refusal().is_some();
        let outcome = wait(&mut child, control, &target, &path, limit, stop);
        let notes = self.broker.finish(pid);
        // Stops a request that still waits for the person, before the next host's turn.
        drop(agent);
        drop(turn);
        if outcome == Outcome::Up {
            return Ok(Master {
                child,
                _claim: Box::new(claim),
                #[cfg(target_os = "linux")]
                _owned: owned,
                control: control.clone(),
                target,
                path,
            });
        }
        if outcome != Outcome::Exited {
            let _ = child.kill();
        }
        let _ = child.wait();
        if let Err(error) = control.clear(&target, &path) {
            tracing::warn!(reason = error.code(), "native.control.clear-failed");
        }
        if !cancel.load(Ordering::Acquire)
            && let Some(error) = refusal().take()
        {
            // Out of time while the key waited: no one was there, so SSHable does not ask again.
            return Err(ConnectError::SecurityKey(if outcome == Outcome::Timeout {
                FidoError::Timeout
            } else {
                error
            }));
        }
        let error = match outcome {
            Outcome::Timeout => ConnectError::Timeout,
            Outcome::Cancelled => ConnectError::Cancelled,
            _ => failure(&notes),
        };
        if notes.sent_secret()
            && (error.retry() || matches!(error, ConnectError::HostKeyChanged { .. }))
        {
            Err(ConnectError::EndedAfterSecret)
        } else {
            Err(error)
        }
    }
}

impl Entry {
    fn active(&self, cancel: &Arc<AtomicBool>) -> bool {
        Arc::ptr_eq(&self.cancel, cancel) && !matches!(self.phase, Phase::Retiring)
    }

    fn suspend(&mut self) -> Option<Master> {
        self.check_requested = false;
        if matches!(self.phase, Phase::Stopped | Phase::Retiring) {
            return None;
        }
        self.cancel.store(true, Ordering::Release);
        self.cancel = Arc::new(AtomicBool::new(false));
        let phase = if matches!(self.phase, Phase::Starting | Phase::Busy) {
            if self.sent_secret_on_failure {
                self.reason = Some(ConnectError::EndedAfterSecret.to_string());
                Phase::Stopped
            } else {
                // An interrupted sign-in might already have sent its secret.
                self.sent_secret_on_failure = true;
                Phase::Locked
            }
        } else {
            Phase::Locked
        };
        match std::mem::replace(&mut self.phase, phase) {
            Phase::Up(master) => Some(master),
            _ => None,
        }
    }

    fn record_failure(&mut self, error: &ConnectError) {
        match error {
            ConnectError::Locked => self.phase = Phase::Locked,
            ConnectError::Cancelled => return,
            _ => {
                self.failures += 1;
                let used_last_attempt = self.sent_secret_on_failure;
                if matches!(error, ConnectError::EndedAfterSecret) {
                    self.sent_secret_on_failure = true;
                }
                if used_last_attempt && error.retry() {
                    self.phase = Phase::Stopped;
                    self.reason = Some(ConnectError::EndedAfterSecret.to_string());
                    return;
                }
                self.phase = if error.retry() {
                    Phase::Waiting(Instant::now() + delay(self.failures))
                } else {
                    Phase::Stopped
                };
            }
        }
        self.reason = Some(error.to_string());
    }

    fn state(&self) -> State {
        let failed = self.failures >= FAILED;
        match &self.phase {
            Phase::Starting => State::Connecting,
            Phase::Up(_) | Phase::Probing => State::Connected,
            Phase::Locked => State::Locked,
            Phase::Stopped => State::Failed {
                reason: self.reason.clone().unwrap_or_default(),
                retrying: false,
            },
            Phase::Busy | Phase::Waiting(_) if failed => State::Failed {
                reason: self.reason.clone().unwrap_or_default(),
                retrying: true,
            },
            Phase::Busy | Phase::Retiring | Phase::Waiting(_) => State::Reconnecting {
                reason: self.reason.clone(),
            },
        }
    }
}

impl ConnectError {
    /// A short stable name for logs, which never carry the text.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoHostKey => "no-host-key",
            Self::HostKeyChanged { .. } => "host-key-changed",
            Self::WrongPassword => "wrong-password",
            Self::WrongCode => "wrong-code",
            Self::EndedAfterSecret => "ended-after-secret",
            Self::Prompt { .. } => "prompt",
            Self::SignInFailed => "sign-in-failed",
            Self::AlreadyOpen(_) => "already-open",
            Self::Locked => "locked",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::SecurityKey(_) => "security-key",
            Self::Key => "key",
            Self::Ssh(_) => "ssh",
            Self::Control(_) => "control",
            Self::Io(_) => "io",
        }
    }

    /// Whether trying again later may work. A refused sign-in is not retried: a wrong password
    /// sent again and again can lock the account on the server. Nor is a security key that no one
    /// touched, which would blink for an absent person.
    fn retry(&self) -> bool {
        if matches!(
            self,
            Self::Control(ControlError::Collision { .. } | ControlError::TooLong(_))
        ) {
            return false;
        }
        matches!(
            self,
            Self::SignInFailed
                | Self::EndedAfterSecret
                | Self::Timeout
                | Self::AlreadyOpen(_)
                | Self::Ssh(_)
                | Self::Control(_)
                | Self::Io(_)
        )
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHostKey => formatter.write_str(
                "No host key is pinned for this host. Run Test Connection and accept its key first.",
            ),
            Self::HostKeyChanged { offered } => {
                formatter.write_str(
                    "The host key changed. SSHable stopped before sending any secret. Check the host, then accept the new key in the host form if it is expected.",
                )?;
                match offered {
                    Some(offered) => write!(formatter, " The host offered {offered}."),
                    None => Ok(()),
                }
            }
            Self::WrongPassword => formatter.write_str("The server did not accept the password."),
            Self::WrongCode => formatter.write_str(
                "The server did not accept the TOTP code. Check the secret and this computer's clock.",
            ),
            Self::EndedAfterSecret => formatter.write_str(
                "The connection ended after SSHable supplied a sign-in secret.",
            ),
            Self::Prompt { sent_secret } => formatter.write_str(if *sent_secret {
                "SSHable supplied a sign-in secret and declined a further prompt."
            } else {
                "SSHable declined a prompt before supplying any sign-in secret."
            }),
            Self::SignInFailed => formatter.write_str(
                "SSH stopped before SSHable supplied a sign-in secret.",
            ),
            Self::AlreadyOpen(path) => write!(
                formatter,
                "Another connection already uses {}. Close it first.",
                path.display()
            ),
            Self::Locked => formatter.write_str("The store is locked. Unlock it to connect."),
            Self::Cancelled => formatter.write_str("The host was turned off while it signed in."),
            Self::Timeout => formatter.write_str("The sign-in took too long and was stopped."),
            Self::SecurityKey(FidoError::Unknown) => formatter.write_str(
                "The connected security key does not hold this host's key. Plug in the right one and try again.",
            ),
            Self::SecurityKey(error) => error.fmt(formatter),
            Self::Key => formatter.write_str("The host's stored key cannot be opened."),
            Self::Ssh(detail) => write!(formatter, "ssh stopped: {detail}"),
            Self::Control(error) => error.fmt(formatter),
            Self::Io(error) => write!(formatter, "The connection could not start: {error}"),
        }
    }
}

impl std::error::Error for ConnectError {}

impl From<ControlError> for ConnectError {
    fn from(error: ControlError) -> Self {
        Self::Control(error)
    }
}

impl From<io::Error> for ConnectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn running(child: &mut Child) -> bool {
    matches!(child.try_wait(), Ok(None))
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Up,
    Exited,
    Timeout,
    Cancelled,
}

/// Waits until the master answers on its socket, exits, runs out of time or is cancelled.
fn wait(
    child: &mut Child,
    control: &ControlPath,
    target: &Target,
    path: &Path,
    limit: Duration,
    stop: impl Fn() -> bool,
) -> Outcome {
    let deadline = Instant::now() + limit;
    loop {
        if !running(child) {
            return Outcome::Exited;
        }
        // The master listens only after it signed in.
        if owns_control_socket(path, child.id()) && control.alive(target) {
            return Outcome::Up;
        }
        if stop() {
            return Outcome::Cancelled;
        }
        if Instant::now() > deadline {
            return Outcome::Timeout;
        }
        std::thread::sleep(POLL);
    }
}

/// Whether `master` still reaches its host: `true` runs there through the socket within
/// [`PROBE`]. Any answer counts, even a refusal to run it; only silence means the link is dead.
fn answers(master: &Master, cancel: &AtomicBool) -> bool {
    let deadline = Instant::now() + PROBE;
    if !master.owns_socket() {
        return false;
    }
    let mut check = master.control.ssh(&master.target, &["-O", "check"]);
    if !local_command(&mut check, cancel, deadline).is_some_and(|result| result.success()) {
        return false;
    }
    let mut probe = master.control.ssh(
        &master.target,
        &[
            "-o",
            "ControlMaster=no",
            "-o",
            "BatchMode=yes",
            "-o",
            "ProxyCommand=false",
            "-T",
        ],
    );
    probe.arg("true");
    local_command(&mut probe, cancel, deadline).is_some() && master.owns_socket()
}

impl Master {
    fn owns_socket(&self) -> bool {
        owns_control_socket(&self.path, self.child.id())
    }
}

fn owns_control_socket(path: &Path, pid: u32) -> bool {
    open_control_socket(path)
        .and_then(|stream| Peer::of(&stream))
        .is_ok_and(|peer| peer.mine() && peer.process == pid)
}

/// How long to wait before reconnect attempt `failures + 1`: 2, 4, 8 and 16 seconds, then
/// [`SLOW`] once the row shows Failed.
fn delay(failures: u32) -> Duration {
    if failures >= FAILED {
        SLOW
    } else {
        Duration::from_secs(1 << failures)
    }
}

/// Asks the master to exit, kills it when it does not, and removes its socket.
fn stop(mut master: Master) {
    let deadline = Instant::now() + EXIT;
    if master.owns_socket() {
        let mut exit = master.control.ssh(&master.target, &["-O", "exit"]);
        let _ = local_command(&mut exit, &AtomicBool::new(false), deadline);
        while running(&mut master.child) && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
    }
    if running(&mut master.child) {
        let _ = master.child.kill();
    }
    let _ = master.child.wait();
    if let Err(error) = master.control.clear(&master.target, &master.path) {
        tracing::warn!(reason = error.code(), "native.control.clear-failed");
    }
}

/// Explains a sign-in using broker events. SSH output can contain server-supplied text.
fn failure(notes: &Notes) -> ConnectError {
    if !notes.sent_secret()
        && let Some(fingerprint) = &notes.untrusted_key
    {
        return ConnectError::HostKeyChanged {
            offered: Some(fingerprint.clone()),
        };
    }
    if notes.passwords > 1 {
        return ConnectError::WrongPassword;
    }
    if notes.codes > 1 {
        return ConnectError::WrongCode;
    }
    if notes.refused {
        return ConnectError::Prompt {
            sent_secret: notes.sent_secret(),
        };
    }
    if notes.sent_secret() {
        ConnectError::EndedAfterSecret
    } else {
        ConnectError::SignInFailed
    }
}

/// A path as an `ssh -o` value, where `%` starts a token.
fn escape(path: &Path) -> String {
    path.to_string_lossy().replace('%', "%%")
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::fido::Hid;

    #[test]
    fn explains_failures_from_local_sign_in_events() {
        let none = Notes::default();
        assert!(matches!(failure(&none), ConnectError::SignInFailed));
        let changed = Notes {
            untrusted_key: Some("SHA256:abc".to_owned()),
            ..Notes::default()
        };
        assert!(matches!(
            failure(&changed),
            ConnectError::HostKeyChanged { offered: Some(ref offered) } if offered == "SHA256:abc"
        ));
        let twice = Notes {
            passwords: 2,
            refused: true,
            ..Notes::default()
        };
        assert!(matches!(failure(&twice), ConnectError::WrongPassword));
        let refusal = Notes {
            refused: true,
            ..Notes::default()
        };
        assert!(matches!(
            failure(&refusal),
            ConnectError::Prompt { sent_secret: false }
        ));
        let after_password = Notes {
            passwords: 1,
            ..changed
        };
        assert!(matches!(
            failure(&after_password),
            ConnectError::EndedAfterSecret
        ));
    }

    #[test]
    fn backs_off_then_retries_slowly() {
        let delays: Vec<u64> = (1..=6).map(|failures| delay(failures).as_secs()).collect();
        assert_eq!(delays, [2, 4, 8, 16, 300, 300]);
    }

    #[test]
    fn retries_only_what_may_pass_later() {
        assert!(ConnectError::SignInFailed.retry());
        assert!(ConnectError::Timeout.retry());
        assert!(!ConnectError::WrongPassword.retry());
        assert!(!ConnectError::HostKeyChanged { offered: None }.retry());
        assert!(!ConnectError::Locked.retry());
    }

    #[test]
    fn caps_failures_after_sending_a_secret() {
        let mut entry = Entry {
            control: ControlPath::default(),
            cancel: Arc::default(),
            phase: Phase::Busy,
            failures: 0,
            sent_secret_on_failure: false,
            check_requested: false,
            reason: None,
            signed_in: None,
        };
        entry.record_failure(&ConnectError::EndedAfterSecret);
        assert!(matches!(entry.phase, Phase::Waiting(_)));
        entry.record_failure(&ConnectError::Locked);
        entry.record_failure(&ConnectError::Timeout);
        assert!(matches!(entry.phase, Phase::Stopped));
        assert_eq!(
            entry.reason.as_deref(),
            Some(ConnectError::EndedAfterSecret.to_string().as_str())
        );
    }

    #[test]
    fn escapes_tokens_in_paths() {
        assert_eq!(escape(Path::new("/run/a%b")), "/run/a%%b");
    }

    #[test]
    fn refuses_runtime_paths_ssh_cannot_carry() {
        let error = Connections::new(
            Path::new("/tmp/with space"),
            PathBuf::from("/bin/true"),
            Arc::new(SecurityKeys::new(Box::new(Hid::default()))),
            |_: &str| Err(ConnectError::Locked),
        );
        assert!(matches!(error, Err(ConnectError::Ssh(_))));
    }
}
