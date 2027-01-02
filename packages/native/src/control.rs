//! The control socket of an enabled host (#12, ADR-001): the `ControlPath` pattern setting, its
//! expansion through the system `ssh`, the socket directory and stale socket cleanup.
//!
//! OpenSSH expands the pattern, never SSHable: `ssh -G` with the same options as the master gives
//! the exact path a terminal `ssh` computes, `%C` included.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use serde::{Deserialize, Serialize};

/// ControlPath tokens supported by the minimum OpenSSH client.
const TOKENS: &str = "CdhikLlnpru%";
const SOCKET_DIRECTORY: &str = "~/.ssh/sockets";

/// `sun_path` holds this many bytes, the closing NUL included.
#[cfg(target_os = "macos")]
const SUN_PATH: usize = 104;
#[cfg(not(target_os = "macos"))]
const SUN_PATH: usize = 108;

/// The master first listens on `<path>.<16 random characters>` and then links it to the path
/// (`mux.c`), so the temporary name is the one that must fit.
const LISTEN_SUFFIX: usize = 17;

/// A validated `ControlPath` pattern, the same for every host (a host override waits until a host
/// needs one).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ControlPath(String);

/// The host, port and user a master connects with, as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
}

/// Why a pattern, its socket or its directory cannot be used. The text is for the person.
#[derive(Debug)]
pub enum ControlError {
    /// The pattern is not one SSHable accepts.
    Pattern(&'static str),
    /// The system `ssh` could not be run or refused the options.
    Ssh(String),
    /// The socket directory is not owned by the person or other users can write to it.
    Unsafe(PathBuf),
    /// Something other than a socket sits at the socket path.
    Occupied(PathBuf),
    TooLong(PathBuf),
    Collision {
        path: PathBuf,
        first: String,
        second: String,
    },
    Io(io::Error),
}

impl ControlPath {
    pub const DEFAULT: &str = "~/.ssh/sockets/%C";

    /// Accepts a socket pattern. A filename by itself uses the standard socket directory.
    pub fn new(pattern: impl Into<String>) -> Result<Self, ControlError> {
        let mut pattern = pattern.into();
        if !(pattern.starts_with('/') || pattern.starts_with("~/")) {
            if pattern.contains('/') || pattern.starts_with('~') {
                return Err(ControlError::Pattern(
                    "Use an absolute path, a path starting with ~/, or just a filename such as %h.socket.",
                ));
            }
            pattern = format!("{SOCKET_DIRECTORY}/{pattern}");
        }
        if pattern.ends_with('/') {
            return Err(ControlError::Pattern(
                "The control path needs a socket filename.",
            ));
        }
        if pattern.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '#' | '$')
        }) {
            return Err(ControlError::Pattern(
                "The control path cannot contain spaces, quotes, backslashes, # or $.",
            ));
        }
        let mut identifies_connection = false;
        let mut chars = pattern.chars();
        while let Some(c) = chars.next() {
            if c == '%' {
                match chars.next() {
                    Some(token) if TOKENS.contains(token) => {
                        identifies_connection |= "Chknpr".contains(token);
                    }
                    _ => {
                        return Err(ControlError::Pattern(
                            "Use only the OpenSSH ControlPath tokens %C, %d, %h, %i, %k, %L, %l, %n, %p, %r, %u and %%.",
                        ));
                    }
                }
            }
        }
        if !identifies_connection {
            return Err(ControlError::Pattern(
                "Include a connection token such as %h, %p, %r or %C in the control path.",
            ));
        }
        Ok(Self(pattern))
    }

    pub fn pattern(&self) -> &str {
        &self.0
    }

    /// The `~/.ssh/config` lines that make a terminal `ssh` find SSHable's sockets. SSHable shows
    /// them and never edits the file.
    pub fn config(&self) -> String {
        format!("Host *\n    ControlPath {}\n", self.0)
    }

    /// The socket path of a target, expanded by `ssh -G` exactly as a master would.
    pub fn socket(&self, target: &Target) -> Result<PathBuf, ControlError> {
        let output = self
            .ssh(target, &["-G"])
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| ControlError::Ssh(error.to_string()))?;
        if !output.status.success() {
            return Err(ControlError::Ssh(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        let path = String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("controlpath "))
            .map(PathBuf::from)
            .ok_or_else(|| ControlError::Ssh("ssh -G printed no controlpath".to_owned()))?;
        if too_long(&path) {
            return Err(ControlError::TooLong(path));
        }
        Ok(path)
    }

    pub(crate) fn check_targets(
        &self,
        targets: impl IntoIterator<Item = (String, Target)>,
    ) -> Result<(), ControlError> {
        let mut paths = HashMap::new();
        for (name, target) in targets {
            let path = self.socket(&target)?;
            if let Some(first) = paths.insert(socket_identity(&path), name.clone()) {
                return Err(ControlError::Collision {
                    path,
                    first,
                    second: name,
                });
            }
        }
        Ok(())
    }

    /// Whether a master answers on the target's socket (`ssh -O check`).
    pub fn alive(&self, target: &Target) -> bool {
        let mut check = self.ssh(target, &["-O", "check"]);
        local_command(
            &mut check,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(2),
        )
        .is_some_and(|status| status.success())
    }

    /// Readies the target's socket path before a master starts: creates the directory (`0700`)
    /// when missing, refuses an unsafe one, and removes a socket that no master answers on, such as
    /// one left by a crash. Returns the path.
    pub fn prepare(&self, target: &Target) -> Result<PathBuf, ControlError> {
        let path = self.socket(target)?;
        if let Some(directory) = path.parent() {
            secure(directory)?;
        }
        self.clear(target, &path)?;
        Ok(path)
    }

    /// Removes a stale socket only when no server listens on it.
    pub fn clear(&self, _target: &Target, path: &Path) -> Result<(), ControlError> {
        let before = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(ControlError::Io(error)),
        };
        if !before.file_type().is_socket() {
            return Err(ControlError::Occupied(path.to_owned()));
        }
        match open_control_socket(path) {
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
            Err(error) => return Err(ControlError::Io(error)),
        }
        match fs::symlink_metadata(path) {
            Ok(after) if before.dev() == after.dev() && before.ino() == after.ino() => {}
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(ControlError::Io(error)),
        }
        match fs::remove_file(path) {
            Ok(()) => {
                tracing::info!("native.control.socket.stale-removed");
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(ControlError::Io(error)),
        }
    }

    /// `ssh` with the master's connection options and none of the person's configuration.
    pub(crate) fn ssh(&self, target: &Target, extra: &[&str]) -> Command {
        let mut command = Command::new("ssh");
        command
            .args(["-F", "/dev/null", "-o"])
            .arg(format!("ControlPath={}", self.0))
            .arg("-p")
            .arg(target.port.to_string())
            .arg("-l")
            .arg(&target.user)
            .args(extra)
            .arg("--")
            .arg(&target.host)
            .stdin(Stdio::null());
        command
    }
}

impl Default for ControlPath {
    fn default() -> Self {
        Self(Self::DEFAULT.to_owned())
    }
}

impl TryFrom<String> for ControlPath {
    type Error = ControlError;

    fn try_from(pattern: String) -> Result<Self, Self::Error> {
        Self::new(pattern)
    }
}

impl From<ControlPath> for String {
    fn from(path: ControlPath) -> Self {
        path.0
    }
}

impl Target {
    /// The `ssh` command a terminal runs to reuse the target's socket, ready to paste.
    pub fn command(&self) -> String {
        let mut command = String::from("ssh ");
        if self.port != 22 {
            command.push_str(&format!("-p {} ", self.port));
        }
        command.push_str(&quote(&format!("{}@{}", self.user, self.host)));
        command
    }
}

impl ControlError {
    /// A short stable name for logs: the text can hold socket paths with host names and `ssh`'s
    /// own messages, which stay out of logs.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Pattern(_) => "pattern",
            Self::Ssh(_) => "ssh",
            Self::Unsafe(_) => "unsafe",
            Self::Occupied(_) => "occupied",
            Self::TooLong(_) => "too-long",
            Self::Collision { .. } => "collision",
            Self::Io(_) => "io",
        }
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pattern(reason) => formatter.write_str(reason),
            Self::Ssh(detail) => {
                write!(formatter, "ssh could not expand the control path: {detail}")
            }
            Self::Unsafe(path) => write!(
                formatter,
                "The socket folder {} must belong to you and no other user may write to it.",
                path.display()
            ),
            Self::Occupied(path) => write!(
                formatter,
                "{} exists and is not a socket. Move it away or choose another control path.",
                path.display()
            ),
            Self::TooLong(path) => write!(
                formatter,
                "The expanded control path {} is too long. Use a shorter folder or filename.",
                path.display(),
            ),
            Self::Collision {
                path,
                first,
                second,
            } => write!(
                formatter,
                "{} and {} use the same control socket ({}). Add %p or %r, or use %C.",
                first,
                second,
                path.display(),
            ),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ControlError {}

/// Compares socket names through equivalent paths without following the socket itself.
pub(crate) fn socket_identity(path: &Path) -> PathBuf {
    path.parent()
        .and_then(|directory| fs::canonicalize(directory).ok())
        .zip(path.file_name())
        .map_or_else(|| path.to_owned(), |(parent, name)| parent.join(name))
}

/// Whether the master's temporary listening name would not fit a Unix socket address.
pub fn too_long(path: &Path) -> bool {
    path.as_os_str().len() + LISTEN_SUFFIX >= SUN_PATH
}

/// Creates `directory` with mode `0700` when missing and accepts it only when it belongs to the
/// person and neither the group nor others can write to it.
pub(crate) fn secure(directory: &Path) -> Result<(), ControlError> {
    if !directory.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
            .map_err(ControlError::Io)?;
    }
    let metadata = fs::metadata(directory).map_err(ControlError::Io)?;
    let owner = rustix::process::geteuid().as_raw();
    if !metadata.is_dir() || metadata.uid() != owner || metadata.permissions().mode() & 0o022 != 0 {
        return Err(ControlError::Unsafe(directory.to_owned()));
    }
    Ok(())
}

/// Single-quotes a shell word unless it is made only of characters a shell leaves alone.
fn quote(word: &str) -> String {
    if word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | ':' | '[' | ']'))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

pub(crate) fn open_control_socket(path: &Path) -> io::Result<UnixStream> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket.into())
}

/// Runs a local OpenSSH control command without waiting beyond the caller's deadline.
pub(crate) fn local_command(
    command: &mut Command,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Option<ExitStatus> {
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .ok()?;
    while child.try_wait().is_ok_and(|status| status.is_none()) {
        if Instant::now() >= deadline || cancel.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::net::UnixListener;

    use sha1::Digest;

    fn target() -> Target {
        Target {
            host: "example.org".to_owned(),
            port: 2222,
            user: "alice".to_owned(),
        }
    }

    /// A fresh directory for one test. In `/tmp`, because the temp folder of a macOS user is too deep
    /// for a socket.
    fn scratch(name: &str) -> PathBuf {
        let path = Path::new("/tmp").join(format!("sshable-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    fn hostname() -> String {
        let output = Command::new("hostname").output().expect("hostname runs");
        String::from_utf8(output.stdout)
            .expect("utf-8")
            .trim()
            .to_owned()
    }

    fn sha1(input: &str) -> String {
        data_encoding::HEXLOWER.encode(&sha1::Sha1::digest(input))
    }

    #[test]
    fn accepts_default_and_token_patterns() {
        assert_eq!(ControlPath::default().pattern(), "~/.ssh/sockets/%C");
        for pattern in [
            "/run/user/1000/ssh-%C",
            "~/.ssh/cm/%r@%h:%p",
            "~/s/%u-%n-%p-%r-%%",
            "~/.ssh/sockets/%h-%p",
            "%h.socket",
            "%p.socket",
            "%r.socket",
        ] {
            assert!(ControlPath::new(pattern).is_ok(), "{pattern}");
        }
    }

    #[test]
    fn refuses_bad_patterns() {
        for pattern in [
            "",
            "none",
            "sockets/%C",
            "~other/%C",
            "~/.ssh/sockets/%C extra",
            "~/.ssh/sockets/%X/%C",
            "~/.ssh/sockets/%",
            "~/.ssh/${HOME}/%C",
            "~/.ssh/\"%C\"",
            "~/.ssh/sockets/master",
            "~/.ssh/sockets/%h/",
        ] {
            assert!(ControlPath::new(pattern).is_err(), "{pattern:?}");
        }
    }

    #[test]
    fn serializes_as_the_pattern_and_validates_on_read() {
        let json = serde_json::to_string(&ControlPath::default()).expect("serialize");
        assert_eq!(json, "\"~/.ssh/sockets/%C\"");
        assert!(serde_json::from_str::<ControlPath>("\"relative/%C\"").is_err());
    }

    #[test]
    fn shows_config_lines() {
        assert_eq!(
            ControlPath::default().config(),
            "Host *\n    ControlPath ~/.ssh/sockets/%C\n"
        );
    }

    #[test]
    fn builds_the_terminal_command() {
        assert_eq!(target().command(), "ssh -p 2222 alice@example.org");
        let plain = Target {
            port: 22,
            ..target()
        };
        assert_eq!(plain.command(), "ssh alice@example.org");
        let odd = Target {
            user: "it's".to_owned(),
            ..plain
        };
        assert_eq!(odd.command(), r"ssh 'it'\''s@example.org'");
    }

    #[test]
    fn default_expands_to_the_openssh_connection_hash() {
        let path = ControlPath::default().socket(&target()).expect("ssh -G");
        let home = std::env::var("HOME").expect("HOME");
        let hash = sha1(&format!("{}example.org2222alice", hostname()));
        assert_eq!(path, Path::new(&home).join(".ssh/sockets").join(hash));
    }

    #[test]
    fn custom_pattern_expands_its_tokens() {
        let control = ControlPath::new("/tmp/cm/%r@%h:%p-%%").expect("valid");
        let path = control.socket(&target()).expect("ssh -G");
        assert_eq!(path, Path::new("/tmp/cm/alice@example.org:2222-%"));
    }

    #[test]
    fn short_names_expand_and_detect_collisions_between_targets() {
        let control = ControlPath::new("%h.socket").expect("short pattern");
        assert_eq!(control.pattern(), "~/.ssh/sockets/%h.socket");
        assert!(
            control
                .socket(&target())
                .expect("expanded")
                .ends_with("example.org.socket")
        );
        assert!(matches!(
            control.check_targets([
                ("First".to_owned(), target()),
                (
                    "Second".to_owned(),
                    Target {
                        port: 22,
                        user: "bob".to_owned(),
                        ..target()
                    }
                ),
            ]),
            Err(ControlError::Collision { .. })
        ));
        let unique = ControlPath::new("%h-%r-%p-%%.socket").expect("pattern");
        unique
            .check_targets([
                ("First".to_owned(), target()),
                (
                    "Second".to_owned(),
                    Target {
                        port: 22,
                        user: "bob".to_owned(),
                        ..target()
                    },
                ),
            ])
            .expect("distinct sockets");
    }

    #[test]
    fn flags_paths_too_long_for_a_socket() {
        assert!(!too_long(Path::new(
            "/home/alice/.ssh/sockets/0123456789abcdef0123456789abcdef01234567"
        )));
        assert!(too_long(
            &Path::new("/").join("d".repeat(SUN_PATH - LISTEN_SUFFIX))
        ));
    }

    #[test]
    fn rejects_a_path_with_no_room_for_the_listen_suffix() {
        let control = ControlPath::new(format!("/tmp/{}/%h.socket", "d".repeat(SUN_PATH)))
            .expect("valid pattern");
        assert!(matches!(
            control.socket(&target()),
            Err(ControlError::TooLong(_))
        ));
    }

    #[test]
    fn creates_the_directory_private() {
        let root = scratch("create");
        let directory = root.join("a/sockets");
        secure(&directory).expect("created");
        let mode = fs::metadata(&directory)
            .expect("exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn refuses_a_directory_others_can_write() {
        let root = scratch("shared");
        fs::create_dir_all(&root).expect("created");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("chmod");
        assert!(matches!(secure(&root), Err(ControlError::Unsafe(_))));
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn removes_a_stale_socket_and_leaves_other_files() {
        let root = scratch("stale");
        fs::create_dir_all(&root).expect("created");
        let control = ControlPath::new(format!("{}/%C", root.display())).expect("valid");
        let path = control.socket(&target()).expect("ssh -G");

        // A socket with no master behind it, as a crash leaves.
        drop(UnixListener::bind(&path).expect("bind"));
        assert_eq!(control.prepare(&target()).expect("prepared"), path);
        assert!(!path.exists());

        fs::write(&path, "").expect("file");
        assert!(matches!(
            control.clear(&target(), &path),
            Err(ControlError::Occupied(_))
        ));
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn cleanup_leaves_a_listening_socket_that_does_not_answer_check() {
        let root = scratch("slow-socket");
        fs::create_dir_all(&root).expect("created");
        let control = ControlPath::new(format!("{}/%C", root.display())).expect("valid");
        let target = target();
        let path = control.socket(&target).expect("ssh -G");
        let listener = UnixListener::bind(&path).expect("listening");
        assert!(!control.alive(&target), "listener does not answer OpenSSH");
        control
            .clear(&target, &path)
            .expect("checked existing socket");
        assert!(path.exists(), "the other listener still owns its socket");
        drop(listener);
        fs::remove_dir_all(root).expect("cleanup");
    }

    /// A terminal `ssh` with the shown config lines runs a command through a master's socket with
    /// no prompt. Needs a host that accepts the current user's key without a passphrase:
    /// `SSHABLE_TEST_HOST=user@host:port cargo test -p sshable-native -- --ignored`.
    #[test]
    #[ignore = "needs an SSH server (SSHABLE_TEST_HOST)"]
    fn terminal_ssh_reuses_the_socket() {
        let spec = std::env::var("SSHABLE_TEST_HOST").expect("SSHABLE_TEST_HOST=user@host:port");
        let (user, rest) = spec.split_once('@').expect("user@host:port");
        let (host, port) = rest.rsplit_once(':').expect("host:port");
        let target = Target {
            host: host.to_owned(),
            port: port.parse().expect("port"),
            user: user.to_owned(),
        };
        let root = scratch("terminal");
        fs::create_dir_all(&root).expect("created");
        let control = ControlPath::new(format!("{}/sockets/%C", root.display())).expect("valid");
        let path = control.prepare(&target).expect("prepared");

        // The terminal side: only the shown lines, no keys, no prompts allowed.
        let config = root.join("config");
        fs::write(&config, control.config()).expect("config");
        let terminal = || {
            let output = Command::new("ssh")
                .arg("-F")
                .arg(&config)
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "IdentityFile=none",
                    "-o",
                    "IdentitiesOnly=yes",
                ])
                .args([
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                ])
                .args(["-p", port, "-l", user, host, "echo", "through-socket"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .expect("ssh runs");
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        };
        assert_eq!(
            terminal(),
            "",
            "without a master the terminal cannot sign in"
        );

        let mut master = control
            .ssh(
                &target,
                &[
                    "-M",
                    "-N",
                    "-o",
                    "ControlMaster=yes",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                ],
            )
            .spawn()
            .expect("master starts");
        for _ in 0..100 {
            if control.alive(&target) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(control.alive(&target), "master is up");

        assert_eq!(terminal(), "through-socket");

        master.kill().expect("stop master");
        master.wait().expect("master exits");
        control.clear(&target, &path).expect("cleared");
        assert!(!path.exists());
        fs::remove_dir_all(root).expect("cleanup");
    }
}
