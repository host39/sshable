//! Linux crash recovery for the OpenSSH control masters started by this process.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FlockOperation, flock};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use rustix::process::{Pid, PidfdFlags, Signal, geteuid, pidfd_open, pidfd_send_signal};
use serde::{Deserialize, Serialize};

use crate::connect::peer::Peer;
use crate::store::{item_id, write_atomic};

const MARKER: &str = "SSHABLE_MASTER_ID";
const PREFIX: &str = "master-";
const CLOSE_WAIT: Timespec = Timespec {
    tv_sec: 2,
    tv_nsec: 0,
};

/// A single manager owns the journal directory. An OS lock releases if the manager crashes.
pub(super) struct Ownership {
    directory: PathBuf,
    _lock: File,
    pending: Mutex<Vec<Pending>>,
}

struct Pending {
    file: PathBuf,
    id: String,
    socket: PathBuf,
    until: Instant,
}

/// Recorded before spawning OpenSSH. Removing it is safe after the master has exited.
pub(super) struct OwnedMaster {
    file: PathBuf,
    record: Record,
}

#[derive(Deserialize, Serialize)]
struct Record {
    socket: PathBuf,
    pid: Option<u32>,
}

impl Ownership {
    pub(super) fn open(runtime: &Path) -> io::Result<Self> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(runtime.join("masters.lock"))?;
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::WOULDBLOCK) if Instant::now() < deadline => {
                    // The fd can briefly survive in another process between fork and exec.
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
        let ownership = Self {
            directory: runtime.to_owned(),
            _lock: lock,
            pending: Mutex::default(),
        };
        ownership.reap()?;
        Ok(ownership)
    }

    pub(super) fn prepare(&self, path: &Path, command: &mut Command) -> io::Result<OwnedMaster> {
        let id = item_id();
        let filename = self.directory.join(format!("{PREFIX}{id}"));
        let record = Record {
            socket: path.to_owned(),
            pid: None,
        };
        // Record the path before the child can listen. The ID identifies this process on restart.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&filename)?;
        let guard = OwnedMaster {
            file: filename,
            record,
        };
        file.write_all(&serde_json::to_vec(&guard.record)?)?;
        command.env(MARKER, id);
        Ok(guard)
    }

    fn reap(&self) -> io::Result<()> {
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|name| name.strip_prefix(PREFIX)) else {
                continue;
            };
            if !entry.file_type()?.is_file() {
                continue;
            }
            if id.ends_with(".new") {
                fs::remove_file(entry.path())?;
                continue;
            }
            let file = entry.path();
            let Ok(record) = serde_json::from_slice::<Record>(&fs::read(&file)?) else {
                fs::remove_file(file)?;
                continue;
            };
            match record.pid {
                Some(pid) => {
                    if let Err(error) = terminate_owned(pid, id) {
                        tracing::warn!(kind = ?error.kind(), "native.connection.orphan-close-failed");
                        continue;
                    }
                    fs::remove_file(file)?;
                }
                None if record.socket.is_absolute() => {
                    self.pending
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(Pending {
                            file,
                            id: id.to_owned(),
                            socket: record.socket,
                            until: Instant::now() + Duration::from_secs(45),
                        });
                }
                None => fs::remove_file(file)?,
            }
        }
        self.reap_pending();
        Ok(())
    }

    /// A crashed process can leave a child in exec before the PID or socket is visible.
    /// Retry only the records from before this engine started.
    pub(super) fn reap_pending(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|entry| match entry.try_reap() {
            Ok(true) => {
                let _ = fs::remove_file(&entry.file);
                false
            }
            Ok(false) => Instant::now() < entry.until,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "native.connection.orphan-close-failed");
                false
            }
        });
    }
}

impl Pending {
    fn try_reap(&self) -> io::Result<bool> {
        match socket_owner(&self.socket)
            .and_then(|pid| pid.map_or(Ok(false), |pid| terminate_owned(pid, &self.id)))
        {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "native.connection.orphan-socket-probe-failed");
            }
        }
        for process in fs::read_dir("/proc")? {
            let process = process?;
            let Some(pid) = process
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if !process
                .metadata()
                .is_ok_and(|meta| meta.uid() == geteuid().as_raw())
                || !fs::read_link(process.path().join("exe"))
                    .is_ok_and(|exe| exe.file_name() == Some(OsStr::new("ssh")))
            {
                continue;
            }
            if terminate_owned(pid, &self.id)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl OwnedMaster {
    pub(super) fn process_started(&mut self, pid: u32) -> io::Result<()> {
        self.record.pid = Some(pid);
        write_atomic(&self.file, &serde_json::to_vec(&self.record)?)
    }
}

impl Drop for OwnedMaster {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.file)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!("native.connection.journal-remove-failed");
        }
    }
}

fn socket_owner(path: &Path) -> io::Result<Option<u32>> {
    let stream = match open_socket(path) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::WouldBlock
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let peer = Peer::of(&stream)?;
    Ok(peer.mine().then_some(peer.process))
}

/// Only the identified master may be signalled. A terminal connection on the same path does not
/// carry SSHable's instance identifier. A pidfd binds the signal to the process we inspected.
fn terminate_owned(process: u32, id: &str) -> io::Result<bool> {
    let Some(pid) = Pid::from_raw(process.cast_signed()) else {
        return Ok(false);
    };
    let descriptor = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::SRCH) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let marker = format!("{MARKER}={id}");
    let proc_environ = format!("/proc/{process}/environ");
    let environment = match fs::read(proc_environ) {
        Ok(environment) => environment,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    if !environment
        .split(|&byte| byte == 0)
        .any(|entry| entry == marker.as_bytes())
    {
        return Ok(false);
    }

    match pidfd_send_signal(&descriptor, Signal::TERM) {
        Ok(()) => {}
        Err(rustix::io::Errno::SRCH) => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    let mut events = [PollFd::new(&descriptor, PollFlags::IN)];
    if poll(&mut events, Some(&CLOSE_WAIT))? == 0 {
        pidfd_send_signal(&descriptor, Signal::KILL)?;
        if poll(&mut events, Some(&CLOSE_WAIT))? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "old SSH master did not close",
            ));
        }
    }
    Ok(true)
}

fn open_socket(path: &Path) -> io::Result<UnixStream> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    use crate::connect::owned::{OwnedMaster, Ownership, PREFIX, Record};

    #[test]
    fn recovery_leaves_a_foreign_socket_in_place() {
        let runtime = std::env::temp_dir().join(format!("sshable-foreign-{}", std::process::id()));
        fs::create_dir(&runtime).expect("runtime");
        let path = runtime.join("control.sock");
        let listener = UnixListener::bind(&path).expect("foreign socket");
        let record = runtime.join(format!("{PREFIX}previous-instance"));
        let bytes = serde_json::to_vec(&Record {
            socket: path.clone(),
            pid: None,
        })
        .expect("record");
        fs::write(&record, bytes).expect("journal");
        let ownership = Ownership::open(&runtime).expect("recovery");
        assert!(record.exists());
        assert!(path.exists());
        drop(listener);
        drop(ownership);
        fs::remove_dir_all(runtime).expect("clean up");
    }

    #[test]
    fn recovery_stops_a_recorded_child_before_it_opens_a_socket() {
        let runtime = std::env::temp_dir().join(format!("sshable-starting-{}", std::process::id()));
        fs::create_dir(&runtime).expect("runtime");
        let ownership = Ownership::open(&runtime).expect("journal");
        let mut command = Command::new("sleep");
        command.arg("30");
        let mut record = ownership
            .prepare(&runtime.join("no-socket"), &mut command)
            .expect("record");
        let mut child = command.spawn().expect("fixture");
        record.process_started(child.id()).expect("write PID");
        // Leave the record as a crash would.
        let OwnedMaster { file, .. } = &record;
        let journal = file.clone();
        std::mem::forget(record);
        drop(ownership);

        let recovered = Ownership::open(&runtime);
        let stopped = child.try_wait().expect("look for exit").is_some();
        if !stopped {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(recovered.is_ok(), "{:?}", recovered.err());
        assert!(stopped, "recorded child still running");
        assert!(!journal.exists());
        fs::remove_dir_all(runtime).expect("clean up");
    }

    #[test]
    fn recovery_finds_a_child_before_either_pid_or_socket_is_recorded() {
        let runtime =
            std::env::temp_dir().join(format!("sshable-before-pid-{}", std::process::id()));
        fs::create_dir(&runtime).expect("runtime");
        let ownership = Ownership::open(&runtime).expect("journal");
        let listening = TcpListener::bind("127.0.0.1:0").expect("local fixture socket");
        let port = listening
            .local_addr()
            .expect("local port")
            .port()
            .to_string();
        let mut command = Command::new("ssh");
        command.args(["-F", "/dev/null", "-N", "-p", &port, "127.0.0.1"]);
        let record = ownership
            .prepare(&runtime.join("no-socket"), &mut command)
            .expect("record");
        let mut child = command.spawn().expect("fixture");
        let _peer = listening
            .accept()
            .expect("child connected before authentication");
        let journal = record.file.clone();
        std::mem::forget(record);
        drop(ownership);

        let recovered = Ownership::open(&runtime);
        let stopped = child.try_wait().expect("look for exit").is_some();
        if !stopped {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(recovered.is_ok(), "{:?}", recovered.err());
        assert!(stopped, "SSH child without a recorded PID still running");
        assert!(!journal.exists());
        fs::remove_dir_all(runtime).expect("clean up");
    }
}
