//! The answering side of a sign-in (ADR-001): one Unix socket in SSHable's runtime folder that the
//! askpass and `KnownHostsCommand` helper asks. It answers only processes of the user whose parent
//! (or grandparent) is a master SSHable started, and only with that master's secrets.
//!
//! Prompts are matched by their text, never their position, and each secret is given once per
//! sign-in: a second password prompt means the password was wrong, so SSHable stops instead of
//! retrying into a lockout.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::connect::peer::{Peer, parent_of};
use crate::store::{Totp, fingerprint, normalize};

/// The longest request a helper may send: a prompt, in bytes.
const REQUEST_LIMIT: u64 = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);
/// How `ssh` asks for a PKCS#11 token's PIN, exactly.
const PIN_PROMPT: &str = "Enter PIN for ";

/// The secrets one master may be given, wiped when its sign-in ends.
pub(crate) struct Session {
    pub cancel: Arc<AtomicBool>,
    pub password: Option<Zeroizing<String>>,
    pub totp: Option<Zeroizing<Totp>>,
    pub pin: Option<Zeroizing<String>>,
    /// The pinned host keys, served to `KnownHostsCommand`.
    pub host_keys: Vec<String>,
    pub notes: Notes,
}

/// What happened during a sign-in, for the reason shown when it fails.
#[derive(Debug, Default)]
pub(crate) struct Notes {
    pub passwords: u8,
    pub codes: u8,
    pub pins: u8,
    /// The broker declined a request for a sign-in answer.
    pub refused: bool,
    /// An untrusted public key for this connection, as supplied by OpenSSH.
    pub untrusted_key: Option<String>,
}

impl Notes {
    pub(super) fn sent_secret(&self) -> bool {
        self.passwords != 0 || self.codes != 0 || self.pins != 0
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Prompt {
    Password,
    Code,
    Pin,
    Unknown,
}

pub(crate) struct Broker {
    path: PathBuf,
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

struct Shared {
    /// Sessions by the master's process id.
    sessions: Mutex<HashMap<u32, Session>>,
    stop: AtomicBool,
}

impl Broker {
    /// Listens on `broker.sock` in `directory`, which must be private to the user.
    pub fn start(directory: &Path) -> io::Result<Self> {
        let path = directory.join("broker.sock");
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let shared = Arc::new(Shared {
            sessions: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
        });
        let serving = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("sshable-broker".to_owned())
            .spawn(move || {
                for stream in listener.incoming() {
                    if serving.stop.load(Ordering::Acquire) {
                        break;
                    }
                    if let Err(error) = stream.and_then(|stream| serving.serve(stream)) {
                        tracing::warn!(error = %error, "native.broker.request.failed");
                    }
                }
            })?;
        Ok(Self {
            path,
            shared,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Starts `command` and registers its secrets under its process id before any helper can ask.
    pub fn spawn(&self, command: &mut Command, session: Session) -> io::Result<Child> {
        let mut sessions = self.shared.sessions();
        if self.shared.stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "SSH broker closed",
            ));
        }
        let child = command.spawn()?;
        sessions.insert(child.id(), session);
        Ok(child)
    }

    /// Ends the sign-in of master `pid`: its secrets are wiped and its notes returned.
    pub fn finish(&self, pid: u32) -> Notes {
        self.shared
            .sessions()
            .remove(&pid)
            .map(|session| session.notes)
            .unwrap_or_default()
    }
    pub fn close(&self) {
        if self.shared.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        // Wakes the blocking accept so the thread sees the flag.
        drop(UnixStream::connect(&self.path));
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.path);
        self.shared.sessions().clear();
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    fn sessions(&self) -> MutexGuard<'_, HashMap<u32, Session>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn serve(&self, mut stream: UnixStream) -> io::Result<()> {
        if self.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let peer = Peer::of(&stream)?;
        let mut request = Zeroizing::new(Vec::new());
        (&mut stream)
            .take(REQUEST_LIMIT)
            .read_to_end(&mut request)?;
        let request = String::from_utf8_lossy(&request);
        let (kind, prompt) = request.split_once('\n').unwrap_or((&request, ""));
        let answer = {
            let mut sessions = self.sessions();
            let parent = parent_of(peer.process);
            let master = [parent, parent.and_then(parent_of)]
                .into_iter()
                .flatten()
                .find(|master| sessions.contains_key(master));
            match master {
                Some(master) if peer.mine() => sessions
                    .get_mut(&master)
                    .and_then(|session| session.answer(kind, prompt)),
                _ => {
                    tracing::warn!("native.broker.peer.refused");
                    None
                }
            }
        };
        if let Some(answer) = answer {
            stream.write_all(answer.as_bytes())?;
        }
        Ok(())
    }
}

impl Session {
    fn answer(&mut self, kind: &str, prompt: &str) -> Option<Zeroizing<String>> {
        if self.cancel.load(Ordering::Acquire) {
            return None;
        }
        if kind == "known" {
            if let Some(("HOSTNAME" | "ADDRESS", offered)) = prompt.split_once('\n')
                && let Some(key) = normalize(offered)
                && !self.host_keys.contains(&key)
            {
                self.notes.untrusted_key = fingerprint(&key);
            }
            let mut lines = Zeroizing::new(String::new());
            for key in &self.host_keys {
                // One master asks only for its own host, so any name matches.
                lines.push_str("* ");
                lines.push_str(key);
                lines.push('\n');
            }
            return Some(lines);
        }
        if kind != "ask" {
            return None;
        }
        let answer = match classify(prompt) {
            Prompt::Password => once(&mut self.notes.passwords, self.password.clone()),
            Prompt::Pin => once(&mut self.notes.pins, self.pin.clone()),
            Prompt::Code => once(
                &mut self.notes.codes,
                self.totp.as_ref().map(|totp| totp.code(now())),
            ),
            Prompt::Unknown => None,
        };
        self.notes.refused |= answer.is_none();
        answer
    }
}

/// Gives `secret` the first time only. Counts asks for a secret the host has, so a second one
/// means the first answer was wrong; a missing secret is a refused prompt instead.
fn once(count: &mut u8, secret: Option<Zeroizing<String>>) -> Option<Zeroizing<String>> {
    let secret = secret?;
    *count = count.saturating_add(1);
    (*count == 1).then_some(secret)
}

/// Sorts a prompt by its words. Passphrase and new password prompts are never answered: the
/// passphrase stays inside SSHable and SSHable never changes a password.
///
/// The token PIN goes only to `ssh`'s own prompt (`ssh-pkcs11.c`), which starts with
/// [`PIN_PROMPT`]. A keyboard-interactive prompt carries the server's text after `(user@host) `
/// (`sshconnect2.c`), so a server that asks for a PIN that way gets nothing: the PIN unlocks a
/// local token and never leaves the machine.
fn classify(prompt: &str) -> Prompt {
    if prompt.starts_with(PIN_PROMPT) {
        return Prompt::Pin;
    }
    let lower = question(prompt).to_lowercase();
    if lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| word == "pin")
        || lower.contains("passphrase")
        || lower.contains("new password")
    {
        Prompt::Unknown
    } else if ["verification code", "one-time", "otp", "token"]
        .iter()
        .any(|word| lower.contains(word))
    {
        Prompt::Code
    } else if lower.contains("password") {
        Prompt::Password
    } else if lower.contains("code") {
        Prompt::Code
    } else {
        Prompt::Unknown
    }
}

/// The prompt without the user and host `ssh` names in it (`(alice@nas) Password: `,
/// `alice@nas's password: `), so a user called `totp` never turns a password prompt into a code
/// prompt.
fn question(prompt: &str) -> &str {
    let prompt = prompt.trim_start();
    if prompt.starts_with('(')
        && let Some((_, rest)) = prompt.split_once(") ")
    {
        return rest;
    }
    match prompt.split_once('@') {
        Some((_, rest)) => rest.rsplit_once("'s ").map_or(prompt, |(_, rest)| rest),
        None => prompt,
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session {
            cancel: Arc::default(),
            password: Some(Zeroizing::new("hunter2".to_owned())),
            totp: Some(Zeroizing::new(
                Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").expect("totp"),
            )),
            pin: None,
            host_keys: vec!["ssh-ed25519 AAAA".to_owned()],
            notes: Notes::default(),
        }
    }

    #[test]
    fn sorts_prompts_by_their_words() {
        for (prompt, kind) in [
            ("(alice@nas) Password: ", Prompt::Password),
            ("alice@192.0.2.4's password: ", Prompt::Password),
            ("Password for alice@nas: ", Prompt::Password),
            ("(alice@nas) Verification code: ", Prompt::Code),
            ("(totp@otp.lan) Password: ", Prompt::Password),
            ("token@otp.lan's password: ", Prompt::Password),
            ("(otp@nas) Verification code: ", Prompt::Code),
            ("One-time password (OATH) for `alice': ", Prompt::Code),
            ("Enter OTP: ", Prompt::Code),
            ("Token: ", Prompt::Code),
            ("Enter PIN for 'SoftHSM token': ", Prompt::Pin),
            // Keyboard-interactive: the server's text, never the token PIN.
            (
                "(alice@nas) Enter PIN for 'SoftHSM token': ",
                Prompt::Unknown,
            ),
            ("(alice@nas) PIN: ", Prompt::Unknown),
            ("(alice@nas) Keep typing: password ", Prompt::Password),
            (" Enter PIN for 'SoftHSM token': ", Prompt::Unknown),
            (
                "Enter passphrase for key '/home/alice/.ssh/id_ed25519': ",
                Prompt::Unknown,
            ),
            ("New password: ", Prompt::Unknown),
            (
                "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
                Prompt::Unknown,
            ),
        ] {
            assert_eq!(classify(prompt), kind, "{prompt}");
        }
    }

    #[test]
    fn answers_each_secret_once() {
        let mut session = session();
        let password = session.answer("ask", "Password: ").expect("password");
        assert_eq!(password.as_str(), "hunter2");
        let code = session.answer("ask", "Verification code: ").expect("code");
        assert_eq!(code.len(), 6);
        assert!(session.answer("ask", "Password: ").is_none());
        assert_eq!(session.notes.passwords, 2);
        assert!(session.notes.refused);
    }

    #[test]
    fn refuses_unknown_prompts_without_retaining_their_text() {
        let mut session = session();
        assert!(session.answer("ask", "Favorite color?").is_none());
        assert!(session.notes.refused);
        assert!(!session.notes.sent_secret());
    }

    #[test]
    fn gives_the_token_pin_only_to_ssh() {
        let mut session = session();
        session.pin = Some(Zeroizing::new("123456".to_owned()));
        // A server that turned down the key asks for the PIN through keyboard-interactive.
        assert!(
            session
                .answer("ask", "(alice@nas) Enter PIN for 'SoftHSM token': ")
                .is_none()
        );
        assert_eq!(session.notes.pins, 0);
        let pin = session
            .answer("ask", "Enter PIN for 'SoftHSM token': ")
            .expect("pin");
        assert_eq!(pin.as_str(), "123456");
    }

    #[test]
    fn records_the_offered_public_key_from_the_host_check() {
        let mut session = session();
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICY97hskNLsrWumY0W4NZjWIgUMCqgsBSYDzZO413CPG";
        session.answer("known", &format!("ORDER\n{key}"));
        assert!(session.notes.untrusted_key.is_none());
        session.answer("known", &format!("HOSTNAME\n{key}"));
        assert_eq!(session.notes.untrusted_key, crate::store::fingerprint(key));
    }

    #[test]
    fn serves_the_pinned_host_keys() {
        let mut session = session();
        let known = session.answer("known", "").expect("lines");
        assert_eq!(known.as_str(), "* ssh-ed25519 AAAA\n");
    }
}
