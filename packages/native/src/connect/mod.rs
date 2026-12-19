//! Enabled hosts (#17, ADR-001): the system `ssh` signs in once as a control master and keeps the
//! socket open, so a terminal `ssh` to the same host needs no prompt. SSHable answers the master's
//! prompts through the broker and its key through a private agent, then wipes both once the master
//! is up: an authenticated master needs no secret, and a reconnect (#18) reads them again.
//!
//! Disabling a host, quitting and dropping [`Connections`] close the master and remove its socket.

mod agent;
mod broker;
mod helper;

pub use crate::connect::helper::helper;

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ssh_key::{Algorithm, PrivateKey};
use zeroize::Zeroizing;

use crate::connect::agent::Agent;
use crate::connect::broker::{Broker, Notes, Session};
use crate::connect::helper::{BROKER, KNOWN};
use crate::control::{ControlError, ControlPath, Target, secure};
use crate::store::{Host, Key, KeyKind, Totp, item_id};

/// How long a sign-in may take: the TCP connect (`ConnectTimeout`), the prompts and slow PAM.
const SIGN_IN: Duration = Duration::from_secs(45);
/// How long a master gets to exit after `ssh -O exit` before it is killed.
const EXIT: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_millis(100);
/// The most of a master's error output kept to explain a failure, in bytes.
const STDERR_LIMIT: usize = 8 * 1024;

/// What one sign-in needs, read from the unlocked store and wiped when dropped.
pub struct Login {
    target: Target,
    password: Option<Zeroizing<String>>,
    totp: Option<Zeroizing<Totp>>,
    identity: Identity,
    host_keys: Vec<String>,
}

enum Identity {
    None,
    /// A decrypted private key, served by the agent.
    Agent(Box<PrivateKey>),
    /// `ssh` signs through the token; the PIN answers `Enter PIN for`.
    Pkcs11 {
        provider: String,
        pin: Option<Zeroizing<String>>,
    },
}

/// The running masters of enabled hosts, and the broker that answers their prompts.
pub struct Connections {
    runtime: PathBuf,
    /// The SSHable binary, run by `ssh` in helper mode.
    helper: PathBuf,
    broker: Broker,
    /// Masters by host id; `None` while the host signs in.
    masters: Mutex<HashMap<String, Option<Master>>>,
}

struct Master {
    child: Child,
    control: ControlPath,
    target: Target,
    path: PathBuf,
}

/// Why a host could not be enabled or tested. The text is for the person; it never holds a
/// secret.
#[derive(Debug)]
pub enum ConnectError {
    /// No host key is pinned, so nothing could be checked.
    NoHostKey,
    /// The server's host key is not a pinned one. `offered` is its fingerprint when `ssh` printed
    /// it. SSHable never accepts a new key on its own.
    HostKeyChanged {
        offered: Option<String>,
    },
    /// The server asked for the password a second time.
    WrongPassword,
    /// The server asked for a TOTP code a second time.
    WrongCode,
    /// The server refused the credentials.
    Denied,
    /// The server asked something SSHable does not answer, or a secret the host does not have.
    Prompt(String),
    /// The host could not be reached; the text is `ssh`'s.
    Unreachable(String),
    /// A master that SSHable did not start already answers on the socket.
    AlreadyOpen(PathBuf),
    /// The host was disabled while it signed in.
    Cancelled,
    /// The sign-in did not finish in time.
    Timeout,
    /// The key type cannot sign here yet.
    Unsupported(&'static str),
    /// The stored key does not open; the store is damaged.
    Key,
    /// `ssh` stopped for another reason; the text is its last line.
    Ssh(String),
    Control(ControlError),
    Io(io::Error),
}

impl Login {
    /// The sign-in of `host` with its key from `keys`. The key is decrypted here, in memory.
    pub fn new(host: &Host, keys: &[Key]) -> Result<Self, ConnectError> {
        let key = match &host.key {
            Some(id) => Some(
                keys.iter()
                    .find(|key| &key.id == id)
                    .ok_or(ConnectError::Key)?,
            ),
            None => None,
        };
        let identity = match key.map(|key| &key.kind) {
            None => Identity::None,
            Some(KeyKind::Openssh {
                private,
                passphrase,
            }) => {
                let mut key = PrivateKey::from_openssh(private).map_err(|_| ConnectError::Key)?;
                if key.is_encrypted() {
                    let passphrase = passphrase.as_deref().ok_or(ConnectError::Key)?;
                    key = key
                        .decrypt(passphrase.as_bytes())
                        .map_err(|_| ConnectError::Key)?;
                }
                if matches!(
                    key.algorithm(),
                    Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
                ) {
                    return Err(ConnectError::Unsupported(
                        "Security keys (FIDO2) cannot sign in yet (#35). Use a key file or a PKCS#11 token for this host.",
                    ));
                }
                Identity::Agent(Box::new(key))
            }
            Some(KeyKind::Pkcs11 { provider, pin, .. }) => Identity::Pkcs11 {
                provider: provider.clone(),
                pin: pin.clone().map(Zeroizing::new),
            },
        };
        Ok(Self {
            target: Target {
                host: host.address.clone(),
                port: host.port,
                user: host.user.clone(),
            },
            password: host.password.clone().map(Zeroizing::new),
            totp: host.totp.clone().map(Zeroizing::new),
            identity,
            host_keys: host.host_keys.clone(),
        })
    }

    pub fn target(&self) -> &Target {
        &self.target
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Login").finish_non_exhaustive()
    }
}

impl Connections {
    /// `$XDG_RUNTIME_DIR/sshable`, where the broker and agent sockets live.
    pub fn runtime() -> Option<PathBuf> {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|path| path.join("sshable"))
    }

    /// Readies `runtime` (created `0700`, refused when others can write to it) and starts the
    /// broker. `helper` is the SSHable binary.
    pub fn new(runtime: &Path, helper: PathBuf) -> Result<Self, ConnectError> {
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
        Ok(Self {
            runtime: runtime.to_owned(),
            helper,
            broker: Broker::start(runtime)?,
            masters: Mutex::new(HashMap::new()),
        })
    }

    /// Signs host `id` in and keeps its master on the socket `control` gives. Blocks until the
    /// master is up or the sign-in failed; an enabled host stays as it is.
    pub fn enable(
        &self,
        id: &str,
        login: Login,
        control: &ControlPath,
    ) -> Result<(), ConnectError> {
        {
            let mut masters = self.masters();
            match masters.get_mut(id) {
                None => {}
                Some(None) => return Ok(()),
                Some(Some(master)) => {
                    if running(&mut master.child) {
                        return Ok(());
                    }
                    // The master stopped on its own; reconnecting is #18.
                    if let Some(Some(master)) = masters.remove(id) {
                        stop(master);
                    }
                }
            }
            masters.insert(id.to_owned(), None);
        }
        let result = self.sign_in(login, control);
        let mut masters = self.masters();
        let pending = matches!(masters.get(id), Some(None));
        match result {
            Ok(master) if pending => {
                masters.insert(id.to_owned(), Some(master));
                tracing::info!(host_id = %id, "native.connection.enabled");
                Ok(())
            }
            Ok(master) => {
                drop(masters);
                stop(master);
                Err(ConnectError::Cancelled)
            }
            Err(error) => {
                if pending {
                    masters.remove(id);
                }
                tracing::warn!(host_id = %id, reason = error.code(), "native.connection.failed");
                Err(error)
            }
        }
    }

    /// Closes host `id`'s master and removes its socket. A host still signing in is cancelled.
    pub fn disable(&self, id: &str) {
        let master = self.masters().remove(id).flatten();
        if let Some(master) = master {
            stop(master);
            tracing::info!(host_id = %id, "native.connection.disabled");
        }
    }

    /// Whether host `id`'s master is running.
    pub fn connected(&self, id: &str) -> bool {
        self.masters()
            .get_mut(id)
            .and_then(Option::as_mut)
            .is_some_and(|master| running(&mut master.child))
    }

    /// Test Connection: signs in once with `login` on a socket of its own, then closes it.
    pub fn test(&self, login: Login) -> Result<(), ConnectError> {
        let pattern = format!("{}/test-%C", self.runtime.display());
        let control = ControlPath::new(pattern)?;
        match self.sign_in(login, &control) {
            Ok(master) => {
                stop(master);
                tracing::info!("native.connection.tested");
                Ok(())
            }
            Err(error) => {
                tracing::info!(reason = error.code(), "native.connection.test-failed");
                Err(error)
            }
        }
    }

    /// Closes every master and removes every socket, as quitting does.
    pub fn close(&self) {
        let masters: Vec<Master> = self
            .masters()
            .drain()
            .filter_map(|(_, master)| master)
            .collect();
        for master in masters {
            stop(master);
        }
    }

    fn masters(&self) -> MutexGuard<'_, HashMap<String, Option<Master>>> {
        self.masters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sign_in(&self, login: Login, control: &ControlPath) -> Result<Master, ConnectError> {
        if login.host_keys.is_empty() {
            return Err(ConnectError::NoHostKey);
        }
        let Login {
            target,
            password,
            totp,
            identity,
            host_keys,
        } = login;
        let path = control.prepare(&target)?;
        if control.alive(&target) {
            return Err(ConnectError::AlreadyOpen(path));
        }
        let owner = Arc::new(AtomicU32::new(0));
        let (agent, pin, provider) = match identity {
            Identity::None => (None, None, None),
            Identity::Agent(key) => {
                let socket = self.runtime.join(format!("agent-{}.sock", item_id()));
                (
                    Some(Agent::start(socket, key, Arc::clone(&owner))?),
                    None,
                    None,
                )
            }
            Identity::Pkcs11 { provider, pin } => (None, pin, Some(provider)),
        };
        let mut options = vec![
            "ControlMaster=yes".to_owned(),
            "ControlPersist=no".to_owned(),
            "UserKnownHostsFile=/dev/null".to_owned(),
            "GlobalKnownHostsFile=/dev/null".to_owned(),
            format!("KnownHostsCommand={} {KNOWN}", escape(&self.helper)),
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
            .stderr(Stdio::piped())
            // Away from the terminal SSHable may run in, so a Ctrl-C there is SSHable's alone.
            .process_group(0);
        let session = Session {
            password,
            totp,
            pin,
            host_keys,
            notes: Notes::default(),
        };
        let mut child = self.broker.spawn(&mut command, session)?;
        let pid = child.id();
        owner.store(pid, std::sync::atomic::Ordering::Release);
        let stderr = drain(&mut child);
        let outcome = wait(&mut child, control, &target, &path);
        let notes = self.broker.finish(pid);
        drop(agent);
        match outcome {
            Ok(()) => Ok(Master {
                child,
                control: control.clone(),
                target,
                path,
            }),
            Err(timeout) => {
                if timeout {
                    let _ = child.kill();
                }
                let _ = child.wait();
                let output = stderr.join().unwrap_or_default();
                if let Err(error) = control.clear(&target, &path) {
                    tracing::warn!(error = %error, "native.control.clear-failed");
                }
                Err(if timeout {
                    ConnectError::Timeout
                } else {
                    failure(&notes, &output)
                })
            }
        }
    }
}

impl Drop for Connections {
    fn drop(&mut self) {
        self.close();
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
            Self::Denied => "denied",
            Self::Prompt(_) => "prompt",
            Self::Unreachable(_) => "unreachable",
            Self::AlreadyOpen(_) => "already-open",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Unsupported(_) => "unsupported",
            Self::Key => "key",
            Self::Ssh(_) => "ssh",
            Self::Control(_) => "control",
            Self::Io(_) => "io",
        }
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
            Self::Denied => formatter.write_str(
                "The server refused the sign-in. Check the user, password, TOTP secret and key.",
            ),
            Self::Prompt(prompt) => write!(
                formatter,
                "The server asked \"{prompt}\", which SSHable cannot answer for this host."
            ),
            Self::Unreachable(detail) => write!(formatter, "The host cannot be reached: {detail}"),
            Self::AlreadyOpen(path) => write!(
                formatter,
                "Another connection already uses {}. Close it first.",
                path.display()
            ),
            Self::Cancelled => formatter.write_str("The host was turned off while it signed in."),
            Self::Timeout => formatter.write_str("The sign-in took too long and was stopped."),
            Self::Unsupported(reason) => formatter.write_str(reason),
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

/// Waits until the master answers on its socket. `Err(true)` is a timeout, `Err(false)` an exit.
fn wait(
    child: &mut Child,
    control: &ControlPath,
    target: &Target,
    path: &Path,
) -> Result<(), bool> {
    let deadline = Instant::now() + SIGN_IN;
    loop {
        if !running(child) {
            return Err(false);
        }
        // The master listens only after it signed in.
        if path.exists() && control.alive(target) {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(true);
        }
        std::thread::sleep(POLL);
    }
}

/// Reads the master's error output on a thread, so a full pipe never blocks it. The thread
/// returns the first [`STDERR_LIMIT`] bytes when the master exits.
fn drain(child: &mut Child) -> std::thread::JoinHandle<String> {
    let stderr = child.stderr.take();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut stderr) = stderr {
            let mut buffer = [0u8; 1024];
            while let Ok(read) = stderr.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                let room = STDERR_LIMIT.saturating_sub(kept.len());
                kept.extend_from_slice(&buffer[..read.min(room)]);
            }
        }
        String::from_utf8_lossy(&kept).into_owned()
    })
}

/// Asks the master to exit, kills it when it does not, and removes its socket.
fn stop(mut master: Master) {
    let _ = master
        .control
        .ssh(&master.target, &["-O", "exit"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let deadline = Instant::now() + EXIT;
    while running(&mut master.child) && Instant::now() < deadline {
        std::thread::sleep(POLL);
    }
    if running(&mut master.child) {
        let _ = master.child.kill();
    }
    let _ = master.child.wait();
    if let Err(error) = master.control.clear(&master.target, &master.path) {
        tracing::warn!(error = %error, "native.control.clear-failed");
    }
}

/// The reason a master exited during sign-in, from what the broker saw and what `ssh` printed.
fn failure(notes: &Notes, stderr: &str) -> ConnectError {
    if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
        || stderr.contains("Host key verification failed")
    {
        let offered = stderr
            .split_whitespace()
            .find(|word| word.starts_with("SHA256:"))
            .map(|word| word.trim_end_matches('.').to_owned());
        return ConnectError::HostKeyChanged { offered };
    }
    if notes.passwords > 1 {
        return ConnectError::WrongPassword;
    }
    if notes.codes > 1 {
        return ConnectError::WrongCode;
    }
    if let Some(prompt) = &notes.refused {
        return ConnectError::Prompt(prompt.clone());
    }
    let last = stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("it exited without a message")
        .to_owned();
    if stderr.contains("Permission denied") {
        ConnectError::Denied
    } else if [
        "Connection refused",
        "Could not resolve hostname",
        "timed out",
        "No route to host",
        "Network is unreachable",
        "Connection closed",
        "Connection reset",
    ]
    .iter()
    .any(|marker| stderr.contains(marker))
    {
        ConnectError::Unreachable(last)
    } else {
        ConnectError::Ssh(last)
    }
}

/// A path as an `ssh -o` value, where `%` starts a token.
fn escape(path: &Path) -> String {
    path.to_string_lossy().replace('%', "%%")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explains_failures_in_plain_words() {
        let none = Notes::default();
        let changed = "@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nThe fingerprint for the ED25519 key sent by the remote host is\nSHA256:abc.\nHost key verification failed.\n";
        assert!(matches!(
            failure(&none, changed),
            ConnectError::HostKeyChanged { offered: Some(ref offered) } if offered == "SHA256:abc"
        ));
        let twice = Notes {
            passwords: 2,
            refused: Some("Password:".to_owned()),
            ..Notes::default()
        };
        assert!(matches!(
            failure(
                &twice,
                "alice@nas: Permission denied (keyboard-interactive)."
            ),
            ConnectError::WrongPassword
        ));
        let odd = Notes {
            refused: Some("Favourite colour?".to_owned()),
            ..Notes::default()
        };
        assert!(matches!(failure(&odd, ""), ConnectError::Prompt(_)));
        assert!(matches!(
            failure(&none, "alice@nas: Permission denied (publickey)."),
            ConnectError::Denied
        ));
        assert!(matches!(
            failure(&none, "ssh: connect to host nas port 22: Connection refused\n"),
            ConnectError::Unreachable(ref line) if line.ends_with("Connection refused")
        ));
        assert!(matches!(failure(&none, ""), ConnectError::Ssh(_)));
    }

    #[test]
    fn escapes_tokens_in_paths() {
        assert_eq!(escape(Path::new("/run/a%b")), "/run/a%%b");
    }

    #[test]
    fn refuses_runtime_paths_ssh_cannot_carry() {
        let error = Connections::new(Path::new("/tmp/with space"), PathBuf::from("/bin/true"));
        assert!(matches!(error, Err(ConnectError::Ssh(_))));
    }
}
